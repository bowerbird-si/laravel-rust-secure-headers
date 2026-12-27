# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.4.0] - 2026-12-27

Requires `oxblade` 0.9 (was 0.8) and `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `oxblade` 0.9 (was 0.8) and `laravel-rust` 0.7 (was 0.5).

### Migration from 0.3
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
oxblade = "0.8"
laravel-rust = "0.5"
laravel-rust-secure-headers = "0.3"
```

After:

```toml
[dependencies]
oxblade = "0.9"
laravel-rust = "0.7"
laravel-rust-secure-headers = "0.4"
```

If you use only `laravel-rust-secure-headers-core`, update it to `"0.4"`. The core crate remains independent of Laravel.

## [0.3.0] - 2026-12-22

Requires `oxblade` 0.8 (was 0.7) and `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `oxblade` 0.8 (was 0.7) and `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands and requirement lines in the README and the guides name the current versions. The
  getting-started guide installs the `oxblade` feature from crates.io instead of git, and the notes on
  empty environment variables no longer name an old framework version.

### Migration from 0.2

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
oxblade = "0.7"
laravel-rust = "0.4"
laravel-rust-secure-headers = "0.2"
```

After:

```toml
[dependencies]
oxblade = "0.8"
laravel-rust = "0.5"
laravel-rust-secure-headers = "0.3"
```

If you use only `laravel-rust-secure-headers-core`, update it to `"0.3"`. The core crate remains independent of Laravel.

## [0.2.0] - 2026-12-17

Requires `oxblade` 0.7 (was 0.6) and `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `oxblade` 0.7 (was 0.6) and `laravel-rust` 0.4 (was 0.3).

### Migration from 0.1

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
oxblade = "0.6"
laravel-rust = "0.3"
laravel-rust-secure-headers = "0.1"
```

After:

```toml
[dependencies]
oxblade = "0.7"
laravel-rust = "0.4"
laravel-rust-secure-headers = "0.2"
```

If you use only `laravel-rust-secure-headers-core`, update it to `"0.2"`. The core crate remains independent of Laravel.

## [0.1.0] - 2026-12-15

Requires `laravel-rust` 0.3 (for the adapter crate; `laravel-rust-secure-headers-core` is framework-free).

### Added

- Framework-free `laravel-rust-secure-headers-core` serializer porting `bepsvpt/secure-headers` 9.1.1: `Content-Security-Policy` (directives, keywords, schemes, hashes, nonces, `report-only`, `strict-dynamic`, `sandbox`, `require-trusted-types-for`, `trusted-types`, `block-all-mixed-content`, `upgrade-insecure-requests`, `report-to`, `report-uri`), `Strict-Transport-Security` (with `HstsConfig::is_preload_eligible` and `validate_preload`), `Permissions-Policy`, `Referrer-Policy`, `X-Content-Type-Options`, `X-DNS-Prefetch-Control`, `X-Download-Options`, `X-Frame-Options`, `X-Permitted-Cross-Domain-Policies`, `X-Powered-By` (including legacy `x-power-by`), `X-XSS-Protection`, `Server`, `Cross-Origin-Embedder-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Clear-Site-Data`, `Reporting-Endpoints`, `NEL`, and `Expect-CT`.
- Request-scoped 128-bit CSPRNG `NonceStore` (`getrandom`) with injectable test hooks (`FixedNonceGenerator`, `FnNonceGenerator`), strict header-injection and CSP separator/non-ASCII rejection, canonical RFC 4648 base64 validation, NEL key-collision rejection, and bounded non-blocking regular-file JSON config loading (`MAX_CONFIG_FILE_BYTES`).
- Laravel for Rust adapter `laravel-rust-secure-headers`: `SecureHeadersServiceProvider`, typed `SecureHeadersSection` config (JSON file + environment overrides + startup validation), `SecureHeadersMiddleware` (preserving unrelated response headers with optional `preserve_existing`), `CspNonces` request extension with `CspNonces::scope()`, and opt-in `oxblade` and `minijinja` `csp_nonce()` template helpers.
- Full PHP 8.5 conformance suite (78 generated fixtures across 7 groups), user documentation in `docs/`, `design/threat-model.md`, and two libFuzzer targets under `fuzz/`.
