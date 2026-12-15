# Threat model

This document defines the trust boundaries, security properties, threats, and mitigations for `laravel-rust-secure-headers-core` and `laravel-rust-secure-headers`.

## Scope and assets

The package serializes HTTP security headers (`Content-Security-Policy`, `Strict-Transport-Security`, `Permissions-Policy`, `Referrer-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Cross-Origin-*`, `Clear-Site-Data`, `Reporting-Endpoints`, `NEL`, and `Expect-CT`) and manages per-request CSP nonces for Laravel for Rust applications.

Assets protected:

- **HTTP response integrity:** no header splitting, header smuggling, or injected directives.
- **Browser enforcement policy:** CSP, HSTS, Permissions-Policy, and Cross-Origin headers serialize faithfully and predictably.
- **Per-request CSP nonce secrecy and isolation:** nonces are unpredictable per request and never leak across concurrent or sequential requests.
- **Existing application headers:** middleware never strips or corrupts unrelated headers emitted by application routes, frameworks, or download handlers.

## Trust boundaries

1. **Configuration input -> serializer (`SecureHeadersConfig`, JSON files, environment variables):** treated as potentially malformed or partially controlled (for example, operator typos, external config files, or environment variables). All values are validated before header emission.
2. **Application handlers and templates -> request nonce store (`CspNonces`, `csp_nonce`, `blade`, `minijinja`):** nonces are generated or added inside a task-local per-request scope created by `SecureHeadersMiddleware` and read only when finalizing that same response.
3. **Middleware -> HTTP response (`SecureHeadersMiddleware`):** attaches serialized headers after downstream execution completes and leaves all non-emitted headers untouched.
4. **Browser / network boundary:** outside this crate. TLS termination, reverse-proxy header stripping, and browser policy enforcement happen downstream of this library.

## Threats and mitigations

### 1. HTTP response splitting and control-character injection

- **Threat:** CR (`\r`), LF (`\n`), NUL (`\0`), or other ASCII control characters in any configuration string could split HTTP headers or corrupt downstream proxies.
- **Mitigation:** Every string entering any header — including miscellaneous headers, reporting endpoint names and URLs, CSP directives and tokens (even inside overridden or disabled branches), Permissions-Policy feature names and origins, Expect-CT `report-uri`, and NEL fields — is checked for ASCII control bytes (`< 0x20` and `0x7F`). Violations fail closed with `SecureHeadersError::InvalidHeaderValue`. `SecureHeadersServiceProvider::boot()` runs full header validation at startup, and the middleware converts every header through `http::HeaderName` and `http::HeaderValue`.

### 2. CSP directive and token smuggling

- **Threat:** A configured source token, scheme, `report-to` endpoint, `report-uri`, or `trusted-types` policy containing `;`, `,`, or whitespace could inject extra CSP directives (for example, adding `script-src 'unsafe-inline'`) or alter source semantics.
- **Mitigation:** Individual CSP tokens reject `;`, `,`, and ASCII whitespace with `SecureHeadersError::InvalidHeaderValue`. CSP keywords come only from a fixed allowlist and are always single-quoted (`'self'`, `'strict-dynamic'`, etc.). Nonces and hashes are validated against strict non-empty RFC 4648 base64 (`[A-Za-z0-9+/]+={0,2}` with canonical padding and zero whitespace) and deduplicated in first-seen order within each directive.

### 3. Quoted-header breakout (`Reporting-Endpoints`, `Permissions-Policy`, `Expect-CT`)

- **Threat:** Double quotes (`"`), backslashes (`\`), or whitespace in quoted header values or structured-field keys could break out of quoted strings and inject parameters.
- **Mitigation:** Endpoint and feature keys are validated as lowercase RFC 8941 keys. Quoted values reject `"`, `\`, whitespace, and control characters. `Permissions-Policy` origins and `Expect-CT` `report-uri` additionally pass URL validation before emission.

### 4. Predictable or cross-request leaked CSP nonces

- **Threat:** Low-entropy nonces or a process-global static nonce list in an async server would allow an attacker to guess a nonce or reuse a nonce generated for another user's request.
- **Mitigation:** Production nonces come from 16 bytes (128 bits) of OS CSPRNG entropy via `getrandom`, standard-base64 encoded to 24 ASCII characters. Each request handled by `SecureHeadersMiddleware` creates a fresh `Arc<NonceStore>` stored only in a `tokio::task_local!` scope and the request's `CspNonces` extension; it is dropped when the request finishes. Calling `csp_nonce()` outside an active middleware or `scope_nonces` scope returns `AdapterError::MissingRequestNonceScope` rather than falling back to a global store. Deterministic generators (`FixedNonceGenerator`, `FnNonceGenerator`) are explicit opt-in test hooks.

### 5. HTML attribute escaping mismatch for base64 nonces

- **Threat:** Template engines that HTML-escape `/` as `&#x2f;` would break base64 nonces in `<script nonce="...">` attributes, while raw unescaped output of unvalidated strings would introduce XSS.
- **Mitigation:** Only strings validated against the strict base64 alphabet (`[A-Za-z0-9+/=]`) enter `NonceStore`. Both the `oxblade` and `minijinja` helpers emit validated nonces so `/` is preserved verbatim without permitting quotes, `<`, `>`, or `&`.

### 6. HSTS preload misconfiguration

- **Threat:** Enabling `hsts.preload = true` with `max-age < 31536000` or `include-sub-domains = false` produces a header that fails `hstspreload.org` eligibility requirements while giving operators a false sense of preload readiness.
- **Mitigation:** Serialization stays byte-identical to upstream PHP, and `HstsConfig::is_preload_eligible()` / `HstsConfig::validate_preload()` allow applications and startup checks to enforce `max-age >= 31536000`, `includeSubDomains`, and `preload`.

### 7. Accidental removal of application headers

- **Threat:** Security middleware could strip `Content-Type`, `Set-Cookie`, `Cache-Control`, `Content-Disposition`, or custom headers set by the application.
- **Mitigation:** `SecureHeadersMiddleware` runs downstream handlers first and only writes headers returned by `SecureHeaders::headers_with_nonces`. Empty/disabled headers (including `Server` and `X-Powered-By` by default) are omitted and never remove existing headers. Setting `preserve_existing(true)` (or `SECURE_HEADERS_PRESERVE_EXISTING=true`) additionally keeps application-set values for headers the middleware would otherwise replace.

### 8. Floating-point / JSON encoding edge cases in NEL

- **Threat:** `NaN`, infinite, or out-of-range NEL sampling fractions could produce invalid JSON headers.
- **Mitigation:** `success-fraction` and `failure-fraction` are bounded to `0.0..=1.0` (rejecting `NaN`, infinities, and out-of-range values with `SecureHeadersError::InvalidHeaderValue`).

## Out of scope / application responsibilities

- **TLS termination and HTTPS redirects:** enable HSTS only after every covered host serves valid HTTPS.
- **Reverse-proxy `Server` header removal:** leaving `server = ""` prevents this package from adding a `Server` header; stripping a proxy's own `Server` header must be configured at the proxy or web server.
- **CSP policy design:** this package serializes the policy you configure; choosing strict directives (avoiding `'unsafe-inline'` / `'unsafe-eval'`) and verifying them with a CSP evaluator remains the application's job.
- **Spawned background tasks:** `tokio::task_local!` does not propagate automatically into `tokio::spawn`. Pass `CspNonces` or call `scope_nonces` explicitly if a handler spawns a child task that renders templates.

## Verification

- Differential conformance tests in `crates/laravel-rust-secure-headers-core/tests/conformance.rs` (78 PHP 8.5 fixtures).
- Security test suites in `crates/laravel-rust-secure-headers-core/tests/security.rs` and `crates/laravel-rust-secure-headers/tests/middleware.rs` + `tests/views.rs`.
- Fuzz targets in `fuzz/fuzz_targets/parse_config_and_headers.rs` and `fuzz/fuzz_targets/csp_and_nonces.rs` with committed seed corpora in `fuzz/corpus/`.
- `#![forbid(unsafe_code)]` across all library crates; `cargo-deny` enforced in CI.
