# Security

Trust boundaries, header-injection defenses, nonce entropy and isolation, and the security checks your application still owns.

## What this package enforces

- Both crates compile with `#![forbid(unsafe_code)]`.
- Header values reject ASCII control bytes (`0x00..=0x1F` and `0x7F`). CSP tokens and `Reporting-Endpoints` URLs also reject non-ASCII bytes. Reporting endpoint URLs reject quotes, backslashes, and whitespace.
- CSP source tokens reject directive separators and embedded whitespace. The `allow` list also rejects single quotes, so use the typed keyword, nonce, and hash fields for quoted sources. Trusted Types policy names accept `*` or a non-empty name made of ASCII letters, digits, or `#=_/@.%-` after trimming surrounding spaces.
- Configured nonces, configured hashes, and values passed to `NonceStore::add` require non-empty standard RFC 4648 base64 with zero unused trailing bits. Padding is optional and must be exactly `=` or `==` when present, as required by the length. Whitespace, malformed base64, and hash algorithms outside `sha256`, `sha384`, and `sha512` fail validation even when CSP is disabled or a directive uses `none`.
- Production nonces use 16 bytes of OS randomness. Each request gets a fresh `NonceStore`, which supplies `script-src` and `style-src` nonces in place of their configured lists. If a `SecureHeaders` configuration places static nonces on `script-src` or `style-src` and the request store is empty, serialization fails closed with `SecureHeadersError::InvalidHeaderValue` instead of dropping the directive or activating `'unsafe-inline'`.
- NEL rejects extra keys that normalize to built-in names or to the same name as another extra key. For example, `foo-bar` and `foo_bar` both normalize to `foo_bar`.
- `from_file` checks that the opened handle is a regular file and caps JSON input at 1 MiB. On Unix, it uses `O_NONBLOCK` so opening a FIFO returns without waiting for a writer. Non-regular and oversized files return `SecureHeadersError::ConfigIo`.
- `SecureHeadersServiceProvider::boot()` validates the configuration and serialized headers before serving requests. The middleware writes the headers the serializer emits and preserves unrelated response headers.

## What your application must still do

- Serve HTTPS before enabling HSTS. `validate_preload()` and `is_preload_eligible()` check `max-age >= 31536000`, `includeSubDomains`, and `preload` independently of `hsts.enable`. Submission also requires a valid TLS certificate, same-host HTTP-to-HTTPS redirects if port 80 is open, and HTTPS on every subdomain. [HSTS preload submission requirements](https://hstspreload.org/#submission-requirements)
- Choose valid directive values for pass-through headers such as `Referrer-Policy`, `X-Frame-Options`, and the Cross-Origin headers. These values are checked for ASCII control bytes.
- Configure the reverse proxy to suppress its own `Server` header if needed. Setting `server = ""` omits this package’s `Server` header.
- Author and audit your CSP policy. Use per-request nonces or hashes and test policies in report-only mode before enforcing them.
- Use the default `CsprngNonceGenerator` in production. `FixedNonceGenerator` and `FnNonceGenerator` support deterministic tests.
- Clone the request’s `CspNonces` and call `nonces.scope(future).await` in a spawned task that uses the nonce helpers.

## Threat model and vulnerability reports

- Full threat model: [`design/threat-model.md`](../design/threat-model.md)
- Vulnerability reporting and supported versions: [`SECURITY.md`](../SECURITY.md)
