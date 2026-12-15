use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::config::{decode_object, php_object};
use crate::validation::{base64, header_text, invalid, no_spaces};
use crate::{NonceStore, SecureHeadersError};

const DIRECTIVES: &[&str] = &[
    "base-uri",
    "child-src",
    "connect-src",
    "default-src",
    "fenced-frame-src",
    "font-src",
    "form-action",
    "frame-ancestors",
    "frame-src",
    "img-src",
    "manifest-src",
    "media-src",
    "object-src",
    "prefetch-src",
    "script-src",
    "script-src-attr",
    "script-src-elem",
    "style-src",
    "style-src-attr",
    "style-src-elem",
    "worker-src",
];

const KEYWORDS: &[&str] = &[
    "self",
    "unsafe-inline",
    "unsafe-eval",
    "wasm-unsafe-eval",
    "unsafe-hashes",
    "strict-dynamic",
    "report-sample",
    "unsafe-allow-redirects",
];

const SANDBOX_FLAGS: &[&str] = &[
    "allow-downloads",
    "allow-forms",
    "allow-modals",
    "allow-orientation-lock",
    "allow-pointer-lock",
    "allow-popups",
    "allow-popups-to-escape-sandbox",
    "allow-presentation",
    "allow-same-origin",
    "allow-scripts",
    "allow-storage-access-by-user-activation",
    "allow-top-navigation",
    "allow-top-navigation-by-user-activation",
    "allow-top-navigation-to-custom-protocols",
];

/// PHP `csp` settings. Start with `CspConfig::default()` for the upstream directive order.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub struct CspConfig {
    /// Enable PHP `csp` serialization.
    #[serde(default)]
    pub enable: bool,
    /// PHP `report-only` flag. Emit the report-only header instead.
    #[serde(default)]
    pub report_only: bool,
    /// PHP source directives in insertion order, for example `script-src`.
    #[serde(flatten, deserialize_with = "source_directives")]
    pub directives: IndexMap<String, CspDirective>,
    /// PHP `sandbox` settings.
    #[serde(default, deserialize_with = "php_object")]
    pub sandbox: SandboxConfig,
    /// PHP `require-trusted-types-for` settings.
    #[serde(default, deserialize_with = "php_object")]
    pub require_trusted_types_for: RequireTrustedTypesForConfig,
    /// PHP `trusted-types` settings.
    #[serde(default, deserialize_with = "php_object")]
    pub trusted_types: TrustedTypesConfig,
    /// PHP `block-all-mixed-content` flag.
    #[serde(default)]
    pub block_all_mixed_content: bool,
    /// PHP `upgrade-insecure-requests` flag.
    #[serde(default)]
    pub upgrade_insecure_requests: bool,
    /// PHP `report-to` endpoint name, for example `csp`.
    #[serde(default)]
    pub report_to: Option<String>,
    /// PHP `report-uri` endpoints, for example `/csp-reports`.
    #[serde(default)]
    pub report_uri: Vec<String>,
}

impl Default for CspConfig {
    fn default() -> Self {
        let mut directives: IndexMap<_, _> = DIRECTIVES
            .iter()
            .map(|&name| (String::from(name), CspDirective::default()))
            .collect();
        directives.insert(
            "script-src".into(),
            CspDirective {
                keywords: [
                    "self",
                    "report-sample",
                    "unsafe-inline",
                    "unsafe-eval",
                    "wasm-unsafe-eval",
                    "unsafe-hashes",
                    "strict-dynamic",
                ]
                .into_iter()
                .map(|name| (name.into(), false))
                .collect(),
                hashes: ["sha256", "sha384", "sha512"]
                    .into_iter()
                    .map(|name| (name.into(), Vec::new()))
                    .collect(),
                ..CspDirective::default()
            },
        );

        Self {
            enable: true,
            directives,
            sandbox: SandboxConfig {
                enable: false,
                flags: SANDBOX_FLAGS.iter().map(|&name| (name.into(), false)).collect(),
            },
            report_to: Some(String::new()),
            ..Self::empty()
        }
    }
}

impl CspConfig {
    /// Start with empty PHP `csp` settings, with no enabled flags or directives.
    pub fn empty() -> Self {
        Self {
            enable: false,
            report_only: false,
            directives: IndexMap::new(),
            sandbox: SandboxConfig::default(),
            require_trusted_types_for: RequireTrustedTypesForConfig::default(),
            trusted_types: TrustedTypesConfig::default(),
            block_all_mixed_content: false,
            upgrade_insecure_requests: false,
            report_to: None,
            report_uri: Vec::new(),
        }
    }

    /// Insert or replace a PHP source directive, for example `default-src`.
    #[must_use]
    pub fn with_directive(mut self, name: impl Into<String>, directive: CspDirective) -> Self {
        self.directives.insert(name.into(), directive);
        self
    }

    pub(crate) fn header_name(&self) -> &'static str {
        if self.report_only {
            "Content-Security-Policy-Report-Only"
        } else {
            "Content-Security-Policy"
        }
    }
}

/// A PHP source directive such as `script-src`. For example, use `with_keyword("self", true)`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct CspDirective {
    /// PHP `none` flag. Overrides all other sources.
    pub none: bool,
    /// PHP source keywords and flags in insertion order, for example `unsafe-inline`.
    #[serde(flatten)]
    pub keywords: IndexMap<String, bool>,
    /// PHP `schemes` list, for example `https:`.
    pub schemes: Vec<String>,
    /// PHP `hashes` by algorithm, for example `sha256`.
    #[serde(deserialize_with = "php_object")]
    pub hashes: IndexMap<String, Vec<String>>,
    /// PHP `nonces` list of standard base64 values.
    pub nonces: Vec<String>,
    /// PHP `allow` source expressions, for example `https://cdn.example.test`.
    pub allow: Vec<String>,
}

impl CspDirective {
    /// Set a PHP keyword flag such as `self`.
    #[must_use]
    pub fn with_keyword(mut self, keyword: impl Into<String>, enabled: bool) -> Self {
        self.keywords.insert(keyword.into(), enabled);
        self
    }

    /// Append to PHP's `allow` list, for example `with_source("https://cdn.example.test")`.
    #[must_use]
    pub fn with_source(mut self, source: impl Into<String>) -> Self {
        self.allow.push(source.into());
        self
    }
}

/// PHP `sandbox` settings, including flags such as `allow-forms`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[non_exhaustive]
pub struct SandboxConfig {
    /// PHP `sandbox.enable` flag.
    #[serde(default)]
    pub enable: bool,
    /// PHP `allow-*` flags in insertion order.
    #[serde(flatten)]
    pub flags: IndexMap<String, bool>,
}

impl SandboxConfig {
    /// Set a PHP sandbox flag, for example `with_flag("allow-forms", true)`.
    #[must_use]
    pub fn with_flag(mut self, name: impl Into<String>, enabled: bool) -> Self {
        self.flags.insert(name.into(), enabled);
        self
    }
}

/// PHP `require-trusted-types-for` settings. Set `script` to enforce Trusted Types for script sinks.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct RequireTrustedTypesForConfig {
    /// PHP `script` flag, which serializes as `'script'`.
    pub script: bool,
}

/// PHP `trusted-types` settings, including allowed policy names.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
#[non_exhaustive]
pub struct TrustedTypesConfig {
    /// PHP `trusted-types.enable` flag.
    pub enable: bool,
    /// PHP `none` flag, which disallows all policies.
    pub none: bool,
    /// PHP `allow-duplicates` flag.
    pub allow_duplicates: bool,
    /// PHP `policies` list, for example `default`.
    pub policies: Vec<String>,
}

impl TrustedTypesConfig {
    /// Append to PHP's `policies` list, for example `with_policy("default")`.
    #[must_use]
    pub fn with_policy(mut self, name: impl Into<String>) -> Self {
        self.policies.push(name.into());
        self
    }
}

fn source_directives<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<IndexMap<String, CspDirective>, D::Error> {
    let entries = IndexMap::<String, Value>::deserialize(deserializer)?;
    entries
        .into_iter()
        .map(|(name, value)| {
            let directive = if DIRECTIVES.contains(&name.as_str()) {
                decode_object(value).map_err(serde::de::Error::custom)?
            } else {
                CspDirective::default()
            };
            Ok((name, directive))
        })
        .collect()
}

/// Serializes the value produced by PHP `ContentSecurityPolicyBuilder::get`.
///
/// ```
/// use laravel_rust_secure_headers_core::{ContentSecurityPolicyBuilder, CspConfig, CspDirective};
///
/// let config = CspConfig::default().with_directive(
///     "default-src", CspDirective::default().with_keyword("self", true),
/// );
/// assert_eq!(ContentSecurityPolicyBuilder::new(&config).get().as_deref().ok(), Some("default-src 'self'"));
/// ```
pub struct ContentSecurityPolicyBuilder<'a> {
    config: &'a CspConfig,
    nonces: Option<&'a NonceStore>,
}

impl<'a> ContentSecurityPolicyBuilder<'a> {
    /// Borrow settings like PHP `new ContentSecurityPolicyBuilder($config)`.
    pub fn new(config: &'a CspConfig) -> Self {
        Self { config, nonces: None }
    }

    /// Replace configured `script-src` and `style-src` nonces with the request store, as PHP does.
    #[must_use]
    pub fn with_nonces(mut self, nonces: &'a NonceStore) -> Self {
        self.nonces = Some(nonces);
        self
    }

    /// Build the CSP value like PHP `ContentSecurityPolicyBuilder::get`.
    pub fn get(&self) -> Result<String, SecureHeadersError> {
        let config = self.config;
        let header = config.header_name();
        let [script, style] = self.nonces.map(NonceStore::snapshot).unwrap_or_default();
        let mut sections = Vec::new();

        for (name, directive) in &config.directives {
            csp_text(header, "directive name", name)?;
            if !DIRECTIVES.contains(&name.as_str()) {
                continue;
            }
            let nonces = match name.as_str() {
                "script-src" => self.nonces.map(|_| script.as_slice()),
                "style-src" => self.nonces.map(|_| style.as_slice()),
                _ => None,
            };
            let sources = directive_sources(header, directive, nonces)?;
            if !sources.is_empty() {
                sections.push(format!("{name} {sources}"));
            }
        }
        for (name, nonces) in [("script-src", script), ("style-src", style)] {
            if !nonces.is_empty() && !config.directives.contains_key(name) {
                let sources = directive_sources(header, &CspDirective::default(), Some(&nonces))?;
                sections.push(format!("{name} {sources}"));
            }
        }

        let mut sandbox = vec!["sandbox"];
        for (name, &enabled) in &config.sandbox.flags {
            csp_text(header, "sandbox flag", name)?;
            if enabled && SANDBOX_FLAGS.contains(&name.as_str()) {
                sandbox.push(name);
            }
        }
        if config.sandbox.enable {
            sections.push(sandbox.join(" "));
        }

        if config.require_trusted_types_for.script {
            sections.push("require-trusted-types-for 'script'".into());
        }
        let mut policies = vec!["trusted-types"];
        for policy in &config.trusted_types.policies {
            let policy = csp_token(header, "trusted-types.policies", policy, true)?;
            if policy != "*"
                && (policy.is_empty()
                    || !policy
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"#=_/@.%-".contains(&byte)))
            {
                return Err(invalid(header, "trusted-types.policies"));
            }
            policies.push(policy);
        }
        if config.trusted_types.enable {
            if config.trusted_types.none {
                sections.push("trusted-types 'none'".into());
            } else {
                if config.trusted_types.allow_duplicates {
                    policies.push("'allow-duplicates'");
                }
                sections.push(policies.join(" "));
            }
        }

        if config.block_all_mixed_content {
            sections.push("block-all-mixed-content".into());
        }
        if config.upgrade_insecure_requests {
            sections.push("upgrade-insecure-requests".into());
        }
        if let Some(endpoint) = &config.report_to {
            let endpoint = csp_token(header, "report-to", endpoint, false)?;
            if !endpoint.is_empty() {
                sections.push(format!("report-to {endpoint}"));
            }
        }

        let mut uris = Vec::new();
        for uri in &config.report_uri {
            let uri = csp_token(header, "report-uri", uri, false)?;
            if !uri.is_empty() {
                uris.push(uri);
            }
        }
        if !uris.is_empty() {
            sections.push(format!("report-uri {}", uris.join(" ")));
        }
        Ok(sections.join("; "))
    }
}

fn csp_text(header: &'static str, field: &'static str, value: &str) -> Result<(), SecureHeadersError> {
    if !value.is_ascii() {
        return Err(invalid(header, field));
    }
    header_text(header, field, value)
}

fn csp_token<'a>(
    header: &'static str,
    field: &'static str,
    value: &'a str,
    trim: bool,
) -> Result<&'a str, SecureHeadersError> {
    csp_text(header, field, value)?;
    let value = if trim { value.trim_matches(' ') } else { value };
    no_spaces(header, field, value)?;
    if value.contains([';', ',']) {
        return Err(invalid(header, field));
    }
    Ok(value)
}

fn directive_sources(
    header: &'static str,
    directive: &CspDirective,
    request_nonces: Option<&[String]>,
) -> Result<String, SecureHeadersError> {
    let mut tokens = IndexSet::new();
    for (name, &enabled) in &directive.keywords {
        csp_text(header, "keyword", name)?;
        if enabled && KEYWORDS.contains(&name.as_str()) {
            tokens.insert(format!("'{name}'"));
        }
    }
    for scheme in &directive.schemes {
        let scheme = csp_token(header, "schemes", scheme, true)?;
        if !scheme.is_empty() {
            let token = if scheme.ends_with(':') {
                scheme.into()
            } else {
                format!("{scheme}:")
            };
            tokens.insert(token);
        }
    }
    for (algorithm, hashes) in &directive.hashes {
        if !matches!(algorithm.as_str(), "sha256" | "sha384" | "sha512") {
            return Err(invalid(header, "hash algorithm"));
        }
        for hash in hashes {
            if !base64(hash) {
                return Err(invalid(header, "hashes"));
            }
            tokens.insert(format!("'{algorithm}-{hash}'"));
        }
    }
    for nonce in &directive.nonces {
        if !base64(nonce) {
            return Err(invalid(header, "nonces"));
        }
    }
    // NonceStore validates nonces when they are registered.
    if let Some(store_nonces) = request_nonces {
        if !directive.nonces.is_empty() && store_nonces.is_empty() {
            return Err(invalid(header, "nonces"));
        }
        for nonce in store_nonces {
            tokens.insert(format!("'nonce-{nonce}'"));
        }
    } else {
        for nonce in &directive.nonces {
            tokens.insert(format!("'nonce-{nonce}'"));
        }
    }
    for source in &directive.allow {
        let source = csp_token(header, "allow", source, false)?;
        if source.contains('\'') {
            return Err(invalid(header, "allow"));
        }
        if !source.is_empty() {
            tokens.insert(source.into());
        }
    }

    if directive.none {
        Ok("'none'".into())
    } else {
        Ok(tokens.into_iter().collect::<Vec<_>>().join(" "))
    }
}
