# CSP and nonces

Build Content Security Policy headers with typed directives, automatic keyword quoting, and request-scoped CSPRNG nonces shared with Oxblade and MiniJinja views.

## Directives and source order

`ContentSecurityPolicyBuilder` supports all 21 fetch, document, and navigation directives (`base-uri`, `child-src`, `connect-src`, `default-src`, `fenced-frame-src`, `font-src`, `form-action`, `frame-ancestors`, `frame-src`, `img-src`, `manifest-src`, `media-src`, `object-src`, `prefetch-src`, `script-src`, `script-src-attr`, `script-src-elem`, `style-src`, `style-src-attr`, `style-src-elem`, `worker-src`), followed by:

1. `sandbox` (`enable` plus any of the 14 `allow-*` tokens)
2. `require-trusted-types-for 'script'`
3. `trusted-types` (`none`, named policies, and `'allow-duplicates'`)
4. `block-all-mixed-content`
5. `upgrade-insecure-requests`
6. `report-to`
7. `report-uri`

Within each directive:

- Setting `none = true` emits `'none'` and omits all other sources for that directive.
- Otherwise, sources serialize in the order: quoted keywords (`'self'`, `'unsafe-inline'`, `'unsafe-eval'`, `'wasm-unsafe-eval'`, `'unsafe-hashes'`, `'strict-dynamic'`, `'report-sample'`, `'unsafe-allow-redirects'`), colon-normalized schemes (`https:` or `data:`), validated base64 hashes (`sha256`, `sha384`, `sha512`), validated base64 nonces (`'nonce-...'`), and `allow` entries.
- Duplicate normalized source tokens within a directive are deduplicated while keeping first-seen order.
- Set `csp.report_only = true` to emit `Content-Security-Policy-Report-Only` instead of `Content-Security-Policy`.

## Per-request CSP nonces

`SecureHeadersMiddleware` creates a fresh `NonceStore` for each incoming HTTP request, attaches it as a `CspNonces` request extension, and binds it to a task-local scope while the downstream handler runs. After the handler returns a response, the middleware serializes `Content-Security-Policy` with every nonce generated during that request and drops the store.

Each production nonce uses 16 random bytes (128 bits) from the OS CSPRNG (`getrandom`), encoded as 24 standard base64 characters.

### In route handlers

Call `csp_nonce_script()`, `csp_nonce_style()`, or `csp_nonce(NonceTarget::Script)`, or extract `CspNonces` from `request.extension::<CspNonces>()`:

```rust
use laravel::axum::response::Html;
use laravel_rust_secure_headers::{csp_nonce_script, csp_nonce_style};

async fn page() -> laravel::Result<Html<String>> {
    let script_nonce = csp_nonce_script()?;
    let style_nonce = csp_nonce_style()?;
    Ok(Html(format!(
        r#"<style nonce="{style_nonce}">body {{ margin: 0; }}</style>
<script nonce="{script_nonce}">console.log("ready");</script>"#
    )))
}
```

Remove nonces within the same request with `remove_csp_nonce(target, nonce)` (or `CspNonces::remove`).

### In Oxblade templates (`oxblade` feature)

With `features = ["oxblade"]`, `SecureHeadersServiceProvider` automatically registers the `csp_nonce` Blade helper:

```blade
<script nonce="{{ csp_nonce() }}">
    window.appBooted = true;
</script>
<style nonce="{{ csp_nonce('style') }}">
    .banner { display: block; }
</style>
```

For a standalone Oxblade environment outside `Application`, call `laravel_rust_secure_headers::blade::register(builder)`.

### In MiniJinja templates (`minijinja` feature)

With `features = ["minijinja"]`, `SecureHeadersServiceProvider` registers `csp_nonce` on the application's MiniJinja environment. Both `{{ csp_nonce() }}` and `{{ csp_nonce('style') }}` preserve `/` characters verbatim in HTML attributes while rejecting any non-base64 input.

For a standalone MiniJinja environment, call `laravel_rust_secure_headers::minijinja::register(&mut env)`.

## Deterministic nonces in tests

Never replace the CSPRNG in production. In tests, inject `FixedNonceGenerator` or `FnNonceGenerator` on the middleware or `NonceStore`:

```rust
use laravel_rust_secure_headers::{FixedNonceGenerator, SecureHeadersMiddleware};

let middleware = SecureHeadersMiddleware::new()
    .with_nonce_generator(FixedNonceGenerator::new("Mzk3Nzg4MTcwMiw2MjQ3MTQ3OTk="));
```
