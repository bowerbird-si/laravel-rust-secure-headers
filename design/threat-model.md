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

1. **Configuration input -> serializer (`SecureHeadersConfig`, JSON files, environment variables):** treated as potentially malformed or partially controlled (for example, operator typos, external config files, or environment variables). Header safeguards run before emission, including when a configured header is disabled. Callers choose valid directives for miscellaneous single-value headers.
2. **Application handlers and templates -> request nonce store (`CspNonces`, `csp_nonce`, `blade`, `minijinja`):** nonces are generated or added inside a task-local per-request scope created by `SecureHeadersMiddleware` and read only when finalizing that same response.
3. **Middleware -> HTTP response (`SecureHeadersMiddleware`):** attaches serialized headers after downstream execution completes and leaves all non-emitted headers untouched.
4. **Browser / network boundary:** outside this crate. TLS termination, reverse-proxy header stripping, and browser policy enforcement happen downstream of this library.

## Threats and mitigations

### 1. HTTP response splitting and control-character injection

- **Threat:** CR (`\r`), LF (`\n`), NUL (`\0`), or other ASCII control characters in any configuration string could split HTTP headers or corrupt downstream proxies.
- **Mitigation:** Every string entering any header — including miscellaneous headers, reporting endpoint names and URLs, CSP directives and tokens (even inside overridden or disabled branches), Permissions-Policy feature names and origins, Expect-CT `report-uri`, and NEL fields — is checked for ASCII control bytes (`< 0x20` and `0x7F`). Violations fail closed with `SecureHeadersError::InvalidHeaderValue`. `SecureHeadersServiceProvider::boot()` runs full header validation at startup, and the middleware converts every header through `http::HeaderName` and `http::HeaderValue`.

### 2. CSP directive and token smuggling

- **Threat:** A configured source token, scheme, `report-to` endpoint, `report-uri`, or `trusted-types` policy containing `;`, `,`, or whitespace could inject extra CSP directives (for example, adding `script-src 'unsafe-inline'`) or alter source semantics.
- CSP tokens reject non-ASCII bytes, directive separators, and embedded whitespace. Raw `allow` entries also reject single quotes. Use the typed keyword, nonce, and hash fields to create quoted sources. Trusted Types trims surrounding spaces and accepts only `*` or a non-empty policy name made of ASCII letters, digits, and `#=_/@.%-`.
- Configured hashes and nonces fail closed with `SecureHeadersError::InvalidHeaderValue` even in disabled or overridden directives. They require non-empty standard RFC 4648 base64 with zero unused trailing bits and no whitespace. The exact `=` or `==` padding required by the length may be omitted. Hashes also require a `sha256`, `sha384`, or `sha512` algorithm. Identical source tokens serialize once.

### 3. Quoted-header breakout (`Reporting-Endpoints`, `Permissions-Policy`, `Expect-CT`)

- **Threat:** Double quotes (`"`), backslashes (`\`), or whitespace in quoted header values or structured-field keys could break out of quoted strings and inject parameters.
- **Mitigation:** Endpoint and feature keys follow the RFC 9651 key grammar. Quoted values reject `"`, `\`, whitespace, and control characters. `Reporting-Endpoints` URLs also reject non-ASCII bytes. `Permissions-Policy` origins and `Expect-CT` `report-uri` additionally pass URL validation before emission.

### 4. Predictable or cross-request leaked CSP nonces

- **Threat:** Low-entropy nonces or a process-global static nonce list in an async server would allow an attacker to guess a nonce or reuse a nonce generated for another user's request.
- **Mitigation:** Production nonces come from 16 bytes (128 bits) of OS CSPRNG entropy via `getrandom`, standard-base64 encoded to 24 ASCII characters. Each request handled by `SecureHeadersMiddleware` creates a fresh `Arc<NonceStore>` stored only in a `tokio::task_local!` scope and the request's `CspNonces` extension; the serializer uses that store in place of configured `script-src` and `style-src` nonce lists and fails closed with `SecureHeadersError::InvalidHeaderValue` if a directive had configured static nonces while the request store is empty. Calling `csp_nonce()` outside an active scope returns `AdapterError::MissingRequestNonceScope`. Deterministic generators (`FixedNonceGenerator`, `FnNonceGenerator`) are explicit opt-in test hooks.

### 5. HTML attribute escaping mismatch for base64 nonces

- **Threat:** Template engines that HTML-escape `/` as `&#x2f;` would break base64 nonces in `<script nonce="...">` attributes, while raw unescaped output of unvalidated strings would introduce XSS.
- **Mitigation:** `NonceStore::add` uses the same canonical RFC 4648 base64 validation as CSP configuration. Both the `oxblade` and `minijinja` helpers emit validated nonces so `/` is preserved verbatim without permitting quotes, `<`, `>`, or `&`.

### 6. HSTS preload misconfiguration

- **Threat:** Enabling `hsts.preload = true` with `max-age < 31536000` or `include-sub-domains = false` produces a header that fails `hstspreload.org` eligibility requirements while giving operators a false sense of preload readiness.
- **Mitigation:** The preload helpers check `max-age >= 31536000`, `includeSubDomains`, and `preload` independently of `hsts.enable`. Deployment checks cover the remaining submission requirements, including valid TLS certificates, same-host HTTP-to-HTTPS redirects if port 80 is open, and HTTPS on every subdomain. [HSTS preload submission requirements](https://hstspreload.org/#submission-requirements)

### 7. Accidental removal of application headers

- **Threat:** Security middleware could strip `Content-Type`, `Set-Cookie`, `Cache-Control`, `Content-Disposition`, or custom headers set by the application.
- **Mitigation:** `SecureHeadersMiddleware` runs downstream handlers first and only writes headers returned by `SecureHeaders::headers_with_nonces`. Empty/disabled headers (including `Server` and `X-Powered-By` by default) are omitted and never remove existing headers. Setting `preserve_existing(true)` (or `SECURE_HEADERS_PRESERVE_EXISTING=true`) additionally keeps application-set values for headers the middleware would otherwise replace.

### 8. Invalid or ambiguous NEL JSON

- Non-finite or out-of-range NEL sampling fractions can produce invalid policies. Keys that collide after hyphens become underscores can overwrite a configured value.
- Both sampling fractions must be finite and in `0.0..=1.0`. Built-in NEL names are reserved after normalization, even when absent from the configuration. An extra key that collides with one of those names or with a previous normalized extra key fails with `SecureHeadersError::InvalidHeaderValue`.

### 9. Blocking or unbounded configuration reads

- A FIFO can block startup while a read waits for a writer. An oversized file can consume excessive memory.
- On Unix, `from_file` opens the path with `O_NONBLOCK`. The loader checks that the opened handle refers to a regular file and reads through a 1 MiB cap with one extra byte to detect overflow. Non-regular or oversized input returns `SecureHeadersError::ConfigIo`.

## Out of scope / application responsibilities

- **TLS termination and HTTPS redirects:** enable HSTS only after every covered host serves valid HTTPS.
- **Reverse-proxy `Server` header removal:** leaving `server = ""` prevents this package from adding a `Server` header; stripping a proxy's own `Server` header must be configured at the proxy or web server.
- **CSP policy design:** this package serializes the policy you configure; choosing strict directives (avoiding `'unsafe-inline'` / `'unsafe-eval'`) and verifying them with a CSP evaluator remains the application's job.
- Spawned tasks own their task-local scope. Pass a clone of `CspNonces` and call `nonces.scope(future).await` inside the spawned task.
- Miscellaneous single-value headers such as `Referrer-Policy` and `X-Frame-Options` pass through after a control-byte check. The application chooses valid directive values.

## Verification

- Differential conformance tests in `crates/laravel-rust-secure-headers-core/tests/conformance.rs` (78 PHP 8.5 fixtures).
- Security test suites in `crates/laravel-rust-secure-headers-core/tests/security.rs` and `crates/laravel-rust-secure-headers/tests/middleware.rs` + `tests/views.rs`.
- Fuzz targets in `fuzz/fuzz_targets/parse_config_and_headers.rs` and `fuzz/fuzz_targets/csp_and_nonces.rs` with committed seed corpora in `fuzz/corpus/`.
- `#![forbid(unsafe_code)]` across all library crates; `cargo-deny` enforced in CI.
