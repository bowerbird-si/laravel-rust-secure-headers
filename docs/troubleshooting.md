# Troubleshooting

Diagnose and fix common errors from `SecureHeadersError`, `AdapterError`, middleware ordering, environment variables, and template rendering.

## `AdapterError::MissingRequestNonceScope`

**Symptom:** Calling `csp_nonce()`, `csp_nonce_script()`, `csp_nonce_style()`, or rendering `{{ csp_nonce() }}` in a template fails with `csp_nonce requires SecureHeadersMiddleware or scope_nonces`.

**Cause:** The route is not wrapped in `SecureHeadersMiddleware`, or the template ran inside a `tokio::spawn` task that does not inherit the request's `tokio::task_local!` scope.

**Fix:** Attach `SecureHeadersMiddleware::new()` to the route or middleware group. For spawned tasks or standalone unit tests, wrap the future in `scope_nonces(Arc::clone(&store), async { ... }).await`.

## `SecureHeadersError::InvalidHeaderValue`

**Symptom:** Application boot or `SecureHeaders::headers()` fails with `invalid <Header> <field>`.

**Cause:** A configured header value, CSP source token, reporting endpoint name, Permissions-Policy feature name, or NEL sampling fraction failed validation:

- ASCII control characters (`\r`, `\n`, `\0`, `\t`, `< 0x20`, `0x7F`) are rejected in every field.
- CSP single tokens (`allow`, `schemes`, `report-to`, `report-uri`, `trusted-types.policies`) reject `;`, `,`, and spaces.
- `Reporting-Endpoints` and `Permissions-Policy` keys must be lowercase RFC 8941 keys, and quoted values reject `"` and `\`.
- `nel.success-fraction` and `nel.failure-fraction` must be finite numbers in `0.0..=1.0`.

**Fix:** Split multi-token CSP `allow` strings into separate array elements, remove embedded whitespace or control characters, and verify NEL fractions are between `0.0` and `1.0`.

## `SecureHeadersError::InvalidNonce`

**Symptom:** `NonceStore::add()` or a custom `NonceGenerator` returns `InvalidNonce`.

**Cause:** The supplied nonce is empty, contains whitespace, or is not valid standard RFC 4648 base64 (`[A-Za-z0-9+/]+={0,2}` with valid padding).

**Fix:** Let `NonceStore::generate()` produce 128-bit CSPRNG nonces in production, and supply valid standard base64 strings (such as `"dGVzdA=="`) to `FixedNonceGenerator` in tests.

## `SecureHeadersError::HstsPreloadIneligible`

**Symptom:** `config.hsts.validate_preload()` returns `HstsPreloadIneligible`.

**Cause:** `hstspreload.org` requires all three conditions: `max_age >= 31_536_000`, `include_sub_domains == true`, and `preload == true`.

**Fix:** Set `max_age` to at least `31_536_000` (one year) and enable both `include_sub_domains` and `preload` before calling `validate_preload()`.

## `SecureHeadersError::ConfigFileNotFound` or `ConfigParse`

**Symptom:** `SecureHeadersServiceProvider::boot()` or `SecureHeaders::from_file()` fails at startup.

**Cause:** `SECURE_HEADERS_CONFIG_FILE` points to a missing path, a directory, or invalid JSON.

**Fix:** Verify the file path is readable relative to the working directory and valid JSON matching the keys in [Configuration](configuration.md).

## Empty environment variable does not disable a default header

**Symptom:** Setting `SECURE_HEADERS_X_FRAME_OPTIONS=` in `.env` still emits `X-Frame-Options: sameorigin`.

**Cause:** `laravel-rust` 0.3 treats empty environment variables as unset, so `SecureHeadersSection::x_frame_options` stays `None` and falls back to the base configuration.

**Fix:** Omit the header by setting `"x-frame-options": ""` (or `null`) in your JSON config file, or set `section.headers.x_frame_options = None;` in Rust code.

## Nonce generated in template is missing from `Content-Security-Policy`

**Symptom:** The HTML contains `<script nonce="...">`, but the response has no `Content-Security-Policy` header or lacks that nonce.

**Cause:** Either `csp.enable` is `false`, `script-src.none` (or `style-src.none`) is `true` (which short-circuits the directive to `'none'`), or a different `NonceStore` was scoped than the one used by `SecureHeadersMiddleware`.

**Fix:** Ensure `csp.enable` is `true`, keep `none = false` on any directive that uses nonces, and rely on `SecureHeadersMiddleware` to manage the request's `NonceStore`.
