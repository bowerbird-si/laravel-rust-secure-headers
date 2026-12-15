# Cookbook

Complete, end-to-end recipes for CSP nonces in Oxblade views, HSTS preload verification, JSON configuration files, route-specific overrides, and standalone core usage.

## 1. Strict CSP with per-request nonces in Oxblade

**Goal:** Serve an HTML view with inline scripts and styles authorized exclusively by per-request CSPRNG nonces in `Content-Security-Policy`.

**Setup:** Enable the `oxblade` feature on `laravel-rust-secure-headers` and register `BladeServiceProvider` alongside `SecureHeadersServiceProvider`.

```rust
use laravel::Application;
use laravel::axum::response::Html;
use laravel::view::view;
use laravel_rust_secure_headers::{
    CspDirective, SecureHeadersConfig, SecureHeadersMiddleware, SecureHeadersSection,
    SecureHeadersServiceProvider,
};
use oxblade_laravel::{BladeEngine, BladeServiceProvider};

fn build_app() -> Application {
    Application::configure()
        .with_providers(|providers| {
            providers.add(SecureHeadersServiceProvider);
            providers.add(BladeServiceProvider::new(|_| BladeEngine::new()));
        })
        .with_config(|config, _| {
            if let Some(section) = config.get_mut::<SecureHeadersSection>() {
                let mut headers = SecureHeadersConfig::default();
                headers.csp = headers
                    .csp
                    .with_directive("base-uri", CspDirective::default().with_keyword("self", true))
                    .with_directive(
                        "object-src",
                        {
                            let mut d = CspDirective::default();
                            d.none = true;
                            d
                        },
                    )
                    .with_directive(
                        "script-src",
                        CspDirective::default().with_keyword("strict-dynamic", true),
                    );

                section.headers = headers;
            }
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .get("/", || async {
                        let rendered = view("home.blade.html", ()).render()?;
                        Ok::<_, laravel::Error>(Html(rendered.into_string()))
                    })
                    .middleware(SecureHeadersMiddleware::new());
            });
        })
        .create()
}
```

In `resources/views/home.blade.html`:

```blade
<script nonce="{{ csp_nonce() }}">console.log("loaded");</script>
<style nonce="{{ csp_nonce('style') }}">main { max-width: 60rem; }</style>
```

**How it works and pitfalls:** `SecureHeadersMiddleware` executes the route handler inside a request-local nonce scope before serializing headers. Calling `csp_nonce()` outside the middleware returns `AdapterError::MissingRequestNonceScope` instead of silently emitting an unmatched nonce.

## 2. Check HSTS preload header fields at startup

Enable HSTS and verify the configured header fields for preloading at startup.

```rust
use laravel_rust_secure_headers::{SecureHeaders, SecureHeadersConfig, SecureHeadersError};

fn build_hsts_serializer() -> Result<SecureHeaders, SecureHeadersError> {
    let mut config = SecureHeadersConfig::default();
    config.hsts.enable = true;
    config.hsts.max_age = 63_072_000;
    config.hsts.include_sub_domains = true;
    config.hsts.preload = true;

    config.hsts.validate_preload()?;
    Ok(SecureHeaders::new(config))
}
```

`validate_preload()` and `is_preload_eligible()` check `max-age >= 31536000`, `includeSubDomains`, and `preload` independently of `hsts.enable`. Submission also requires a valid TLS certificate, same-host HTTP-to-HTTPS redirects when listening on port 80, and HTTPS on all subdomains. [HSTS preload submission requirements](https://hstspreload.org/#submission-requirements)

## 3. Load policy from a JSON file with environment overrides

**Goal:** Share a `config/secure-headers.json` file across environments while toggling report-only mode or HSTS through environment variables.

Save `config/secure-headers.json`:

```json
{
  "x-frame-options": "deny",
  "referrer-policy": "strict-origin-when-cross-origin",
  "hsts": {
    "enable": false,
    "max-age": 31536000,
    "include-sub-domains": true,
    "preload": false
  },
  "csp": {
    "enable": true,
    "report-only": true,
    "default-src": { "self": true }
  }
}
```

Point staging or production at the file:

```shellscript
SECURE_HEADERS_CONFIG_FILE=config/secure-headers.json
SECURE_HEADERS_HSTS_ENABLE=true
SECURE_HEADERS_CSP_REPORT_ONLY=false
```

**How it works and pitfalls:** `SecureHeadersServiceProvider::boot()` loads the JSON file, applies environment overrides, and validates every header value. Missing files or malformed JSON fail boot with `SecureHeadersError::ConfigFileNotFound` or `SecureHeadersError::ConfigParse`.

## 4. Keep route-specific headers with `preserve_existing`

Allow a partner site to embed a widget by preserving the route’s `Content-Security-Policy` with a custom `frame-ancestors` directive. Browsers that enforce `frame-ancestors` use it to decide which origins may embed the widget.

```rust
use laravel::axum::http::header::{HeaderName, HeaderValue};
use laravel::axum::response::{IntoResponse, Response};
use laravel_rust_secure_headers::SecureHeadersMiddleware;

async fn embed_widget() -> Response {
    let mut response = "<div>widget</div>".into_response();
    response.headers_mut().insert(
        HeaderName::from_static("content-security-policy"),
        HeaderValue::from_static("frame-ancestors 'self' https://partner.example.test"),
    );
    response
}

fn widget_middleware() -> SecureHeadersMiddleware {
    SecureHeadersMiddleware::new().preserve_existing(true)
}
```

**How it works and pitfalls:** Even with the default `preserve_existing(false)`, the middleware never removes unrelated headers (`Content-Type`, `Set-Cookie`, `Cache-Control`, `Content-Disposition`) or headers whose config value is empty. Enable `preserve_existing(true)` only when routes deliberately override headers that `SecureHeadersMiddleware` also emits.

## 5. Use the framework-free core crate directly

**Goal:** Generate security headers in any Rust HTTP server, reverse proxy, or static-site generator without pulling in `laravel-rust`.

**Setup:** Depend only on `laravel-rust-secure-headers-core`.

```rust
use laravel_rust_secure_headers_core::{
    NonceStore, NonceTarget, SecureHeaders, SecureHeadersConfig, SecureHeadersError,
};

fn build_response_headers() -> Result<Vec<(String, String)>, SecureHeadersError> {
    let mut config = SecureHeadersConfig::default();
    config.csp.upgrade_insecure_requests = true;

    let serializer = SecureHeaders::new(config);
    let request_nonces = NonceStore::default();
    let _script_nonce = request_nonces.generate(NonceTarget::Script)?;

    let headers = serializer.headers_with_nonces(&request_nonces)?;
    Ok(headers.into_iter().collect())
}
```

**How it works and pitfalls:** Create one `SecureHeaders` instance at startup and pass a fresh `NonceStore` per request to `headers_with_nonces(&store)` so concurrent requests stay isolated.
