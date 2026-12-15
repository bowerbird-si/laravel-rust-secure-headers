# Security

Trust boundaries, header-injection defenses, nonce entropy and isolation, and the security checks your application still owns.

## What this package enforces

- **No unsafe code:** Both `laravel-rust-secure-headers-core` and `laravel-rust-secure-headers` compile with `#![forbid(unsafe_code)]`.
- **Control-character and response-splitting rejection:** Every header name, header value, directive name, reporting endpoint, Permissions-Policy origin, Expect-CT `report-uri`, and NEL value rejects ASCII control bytes (`0x00..=0x1F` and `0x7F`), returning `SecureHeadersError::InvalidHeaderValue` before any header is emitted.
- **CSP directive-smuggling rejection:** Individual CSP tokens (`allow`, `schemes`, `report-to`, `report-uri`, `trusted-types.policies`) reject `;`, `,`, and ASCII whitespace. CSP keywords are always single-quoted from a fixed allowlist, and duplicate normalized source tokens are deduplicated in first-seen order.
- **Strict base64 nonces and hashes:** Nonces and `sha256`/`sha384`/`sha512` hashes must be non-empty standard RFC 4648 base64 (`[A-Za-z0-9+/]+={0,2}`) with canonical padding and zero whitespace.
- **128-bit CSPRNG per-request nonces:** Production nonces come from 16 bytes of OS randomness (`getrandom`). `SecureHeadersMiddleware` scopes a fresh `NonceStore` per HTTP request and drops it when the request completes, preventing cross-request nonce leakage in concurrent async servers.
- **HSTS preload eligibility verification:** `HstsConfig::is_preload_eligible()` and `HstsConfig::validate_preload()` verify `max-age >= 31536000`, `includeSubDomains`, and `preload`.
- **Non-dropping middleware:** `SecureHeadersMiddleware` only writes headers that `SecureHeaders` emits; it never removes `Content-Type`, `Set-Cookie`, `Cache-Control`, `Content-Disposition`, or unrelated custom headers, and disabled/empty headers (such as `Server` and `X-Powered-By` by default) are omitted rather than deleting existing headers.
- **Startup validation:** `SecureHeadersServiceProvider::boot()` validates the configured file and serialized headers before serving requests.

## What your application must still do

- **Serve HTTPS before enabling HSTS:** Enabling `hsts.enable = true` on plain HTTP or broken TLS breaks client access for `max-age` seconds.
- **Strip reverse-proxy `Server` headers at the proxy:** Keeping `server = ""` prevents this crate from adding a `Server` header; configuring Nginx, Caddy, or a load balancer to suppress its own `Server` header remains a proxy setting.
- **Author and audit your CSP policy:** This package serializes the directives you configure. Avoid `'unsafe-inline'` and `'unsafe-eval'` where possible, use per-request nonces or hashes, and test policies in `report-only` mode before enforcing them.
- **Never use test nonce generators in production:** `FixedNonceGenerator` and `FnNonceGenerator` exist only for deterministic tests. Leave the default `CsprngNonceGenerator` active in production.
- **Scope spawned tasks explicitly:** If a request handler spawns a child Tokio task that renders templates, pass `CspNonces` or call `scope_nonces` around that task.

## Threat model and vulnerability reports

- Full threat model: [`design/threat-model.md`](../design/threat-model.md)
- Vulnerability reporting and supported versions: [`SECURITY.md`](../SECURITY.md)
