# Configuration

Configure headers in Rust code, load them from a JSON file matching the PHP key names, or override common settings through environment variables.

## Resolution order

`SecureHeadersSection::resolve_config()` builds the active `SecureHeadersConfig` in three steps:

1. Start from `SecureHeadersSection::headers` (defaults to `SecureHeadersConfig::default()`).
2. If `config_file` (`SECURE_HEADERS_CONFIG_FILE`) is set, replace the whole base configuration by loading that JSON file.
3. Apply any set environment overrides on top of the loaded configuration.

`SecureHeadersServiceProvider::boot()` runs `SecureHeadersSection::validate()`, which verifies the file exists, parses cleanly, and passes every header injection check.

## Environment variables

| Variable | Field | Default | Effect |
| --- | --- | --- | --- |
| `SECURE_HEADERS_CONFIG_FILE` | `config_file` | unset | Path to a JSON file using PHP kebab-case keys |
| `SECURE_HEADERS_PRESERVE_EXISTING` | `preserve_existing` | `false` | Keep app-set values for headers the middleware would emit |
| `SECURE_HEADERS_HSTS_ENABLE` | `hsts_enable` | unset | Override `hsts.enable` |
| `SECURE_HEADERS_CSP_ENABLE` | `csp_enable` | unset | Override `csp.enable` |
| `SECURE_HEADERS_CSP_REPORT_ONLY` | `csp_report_only` | unset | Override `csp.report-only` |
| `SECURE_HEADERS_PERMISSIONS_POLICY_ENABLE` | `permissions_policy_enable` | unset | Override `permissions-policy.enable` |
| `SECURE_HEADERS_SERVER` | `server` | unset | Override `Server` header value |
| `SECURE_HEADERS_X_POWERED_BY` | `x_powered_by` | unset | Override `X-Powered-By` header value |
| `SECURE_HEADERS_X_FRAME_OPTIONS` | `x_frame_options` | unset | Override `X-Frame-Options` header value |
| `SECURE_HEADERS_REFERRER_POLICY` | `referrer_policy` | unset | Override `Referrer-Policy` header value |

> **Empty environment values:** `laravel-rust` 0.3 treats an empty environment variable (`KEY=`) as unset. To omit a header that has a non-empty default (such as `X-Frame-Options` or `X-Download-Options`), set it to `""` or `null` in JSON or `None` in Rust code rather than setting an empty environment variable.

## JSON configuration format

JSON files use the same kebab-case keys as `bepsvpt/secure-headers`:

```json
{
  "server": "",
  "x-content-type-options": "nosniff",
  "x-frame-options": "deny",
  "referrer-policy": "strict-origin-when-cross-origin",
  "cross-origin-embedder-policy": "require-corp",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
  "hsts": {
    "enable": true,
    "max-age": 31536000,
    "include-sub-domains": true,
    "preload": true
  },
  "reporting": {
    "csp": "https://reports.example.test/csp",
    "nel": "https://reports.example.test/nel"
  },
  "nel": {
    "enable": true,
    "report-to": "nel",
    "max-age": 86400,
    "include-subdomains": false,
    "success-fraction": 0.0,
    "failure-fraction": 1.0
  },
  "csp": {
    "enable": true,
    "upgrade-insecure-requests": true,
    "default-src": { "none": true },
    "script-src": { "self": true, "strict-dynamic": true },
    "style-src": { "self": true },
    "img-src": { "self": true, "schemes": ["data:", "https:"] },
    "report-to": "csp"
  }
}
```

## Header defaults and omission rules

| Header | Config key | Shipped default | When omitted |
| --- | --- | --- | --- |
| `Reporting-Endpoints` | `reporting` | empty map | When empty |
| `Content-Security-Policy` / `-Report-Only` | `csp` | `enable: true`, empty directives | When `enable: false` or serialized value is empty |
| `Permissions-Policy` | `permissions-policy` | `enable: true`, 36 directives | When `enable: false` or no directives |
| `Strict-Transport-Security` | `hsts` | `enable: false`, `max-age: 31536000` | When `enable: false` |
| `Expect-CT` | `expect-ct` | `enable: false`, `max-age: 2147483648` | When `enable: false` (deprecated) |
| `Clear-Site-Data` | `clear-site-data` | `enable: false`, 5 targets `true` | When `enable: false` or no targets active |
| `NEL` | `nel` | `enable: false`, `report-to: ""` | When `enable: false` or `report-to` is empty |
| `X-Content-Type-Options` | `x-content-type-options` | `"nosniff"` | When `""` or `None` |
| `X-DNS-Prefetch-Control` | `x-dns-prefetch-control` | `""` | When `""` or `None` |
| `X-Download-Options` | `x-download-options` | `"noopen"` | When `""` or `None` |
| `X-Frame-Options` | `x-frame-options` | `"sameorigin"` | When `""` or `None` |
| `X-Permitted-Cross-Domain-Policies` | `x-permitted-cross-domain-policies` | `"none"` | When `""` or `None` |
| `X-Powered-By` | `x-powered-by` (fallback `x-power-by`) | `""` | When `""` or `None` |
| `X-XSS-Protection` | `x-xss-protection` | `""` | When `""` or `None` (`"0"` is emitted) |
| `Referrer-Policy` | `referrer-policy` | `"no-referrer"` | When `""` or `None` |
| `Server` | `server` | `""` | When `""` or `None` |
| `Cross-Origin-Embedder-Policy` | `cross-origin-embedder-policy` | `"unsafe-none"` | When `""` or `None` |
| `Cross-Origin-Opener-Policy` | `cross-origin-opener-policy` | `"unsafe-none"` | When `""` or `None` |
| `Cross-Origin-Resource-Policy` | `cross-origin-resource-policy` | `"cross-origin"` | When `""` or `None` |

## Preserving existing response headers

By default (`preserve_existing = false`), `SecureHeadersMiddleware` replaces any response header that it emits, while leaving every other response header untouched.

Set `preserve_existing(true)` on `SecureHeadersMiddleware` or `SECURE_HEADERS_PRESERVE_EXISTING=true` when route handlers set per-route overrides (such as a relaxed `X-Frame-Options` or route-specific `Content-Security-Policy`) that the middleware must keep.
