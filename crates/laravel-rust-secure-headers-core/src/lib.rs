// Port of bepsvpt/secure-headers 9.1.1 (MIT). See NOTICE for the upstream licence.

//! Framework-free equivalent of PHP `Bepsvpt\SecureHeaders\SecureHeaders`.
//!
//! ```
//! use laravel_rust_secure_headers_core::SecureHeaders;
//!
//! let headers = SecureHeaders::default().headers()?;
//! assert_eq!(headers["X-Content-Type-Options"], "nosniff");
//! # Ok::<(), laravel_rust_secure_headers_core::SecureHeadersError>(())
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod builders;
mod config;
mod csp;
mod error;
mod nonce;
mod validation;

use std::fmt::Write as _;
use std::{fs, io, path::Path};

use indexmap::IndexMap;
use validation::{header_text, invalid, key, no_spaces, quoted};

pub use builders::{
    ClearSiteDataBuilder, ExpectCertificateTransparencyBuilder, PermissionsPolicyBuilder,
    StrictTransportSecurityBuilder,
};
pub use config::{
    ClearSiteDataConfig, ExpectCtConfig, HstsConfig, NelConfig, PermissionDirective, PermissionsPolicyConfig,
    SecureHeadersConfig,
};
pub use csp::{
    ContentSecurityPolicyBuilder, CspConfig, CspDirective, RequireTrustedTypesForConfig, SandboxConfig,
    TrustedTypesConfig,
};
pub use error::SecureHeadersError;
pub use nonce::{
    CsprngNonceGenerator, FixedNonceGenerator, FnNonceGenerator, NonceGenerator, NonceStore, NonceTarget,
};

/// The ordered PHP `SecureHeaders::headers` result, keyed by HTTP header name.
pub type Headers = IndexMap<String, String>;

/// Builds HTTP response headers like PHP `Bepsvpt\SecureHeaders\SecureHeaders`.
///
/// Use `SecureHeaders::default()` for the published PHP defaults. A shared
/// instance can use `headers_with_nonces` with a separate store per request.
#[derive(Debug, Default)]
pub struct SecureHeaders {
    config: SecureHeadersConfig,
    nonces: NonceStore,
}

impl SecureHeaders {
    /// Build a serializer like PHP `new SecureHeaders($config)`.
    pub fn new(config: SecureHeadersConfig) -> Self {
        Self {
            config,
            nonces: NonceStore::default(),
        }
    }

    /// Build a serializer from a JSON representation of PHP's configuration array.
    pub fn from_json_str(input: &str) -> Result<Self, SecureHeadersError> {
        Self::from_json_bytes(input.as_bytes())
    }

    /// Load a JSON configuration file, equivalent to PHP `SecureHeaders::fromFile`.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, SecureHeadersError> {
        let path = path.as_ref();
        let data = fs::read(path).map_err(|source| {
            if source.kind() == io::ErrorKind::NotFound {
                SecureHeadersError::ConfigFileNotFound { path: path.into() }
            } else {
                SecureHeadersError::ConfigIo {
                    path: path.into(),
                    source,
                }
            }
        })?;
        Self::from_json_bytes(&data)
    }

    fn from_json_bytes(input: &[u8]) -> Result<Self, SecureHeadersError> {
        serde_json::from_slice(input)
            .and_then(config::decode_object)
            .map(Self::new)
            .map_err(|source| SecureHeadersError::ConfigParse { source })
    }

    /// Borrow the PHP `SecureHeaders::nonce` equivalent scoped to this serializer.
    pub fn nonces(&self) -> &NonceStore {
        &self.nonces
    }

    /// Return the ordered PHP `SecureHeaders::headers` equivalent using this instance's store.
    pub fn headers(&self) -> Result<Headers, SecureHeadersError> {
        self.headers_with_nonces(&self.nonces)
    }

    /// Return the PHP `SecureHeaders::headers` equivalent with nonces from a separate request store.
    pub fn headers_with_nonces(&self, nonces: &NonceStore) -> Result<Headers, SecureHeadersError> {
        let config = &self.config;
        let mut headers = Headers::new();
        let mut endpoints = Vec::new();
        for (name, url) in &config.reporting {
            key("Reporting-Endpoints", "endpoint name", name)?;
            quoted("Reporting-Endpoints", "endpoint URL", url)?;
            no_spaces("Reporting-Endpoints", "endpoint URL", url)?;
            endpoints.push(format!("{name}=\"{url}\""));
        }
        insert(&mut headers, "Reporting-Endpoints", endpoints.join(", "));

        let csp = ContentSecurityPolicyBuilder::new(&config.csp)
            .with_nonces(nonces)
            .get()?;
        if config.csp.enable {
            insert(&mut headers, config.csp.header_name(), csp);
        }

        let permissions = PermissionsPolicyBuilder::new(&config.permissions_policy).get()?;
        if config.permissions_policy.enable {
            insert(&mut headers, "Permissions-Policy", permissions);
        }
        if config.hsts.enable {
            insert(
                &mut headers,
                "Strict-Transport-Security",
                StrictTransportSecurityBuilder::new(&config.hsts).get(),
            );
        }
        let expect_ct = ExpectCertificateTransparencyBuilder::new(&config.expect_ct).get()?;
        if config.expect_ct.enable {
            insert(&mut headers, "Expect-CT", expect_ct);
        }
        let clear_site_data = ClearSiteDataBuilder::new(&config.clear_site_data).get()?;
        if config.clear_site_data.enable {
            insert(&mut headers, "Clear-Site-Data", clear_site_data);
        }
        if let Some(nel) = network_error_logging(&config.nel)? {
            insert(&mut headers, "NEL", nel);
        }

        if let Some(legacy) = &config.x_power_by {
            header_text("X-Powered-By", "x-power-by", legacy)?;
        }
        for (name, value) in [
            ("X-Content-Type-Options", &config.x_content_type_options),
            ("X-DNS-Prefetch-Control", &config.x_dns_prefetch_control),
            ("X-Download-Options", &config.x_download_options),
            ("X-Frame-Options", &config.x_frame_options),
            (
                "X-Permitted-Cross-Domain-Policies",
                &config.x_permitted_cross_domain_policies,
            ),
            (
                "X-Powered-By",
                if config.x_powered_by.is_some() {
                    &config.x_powered_by
                } else {
                    &config.x_power_by
                },
            ),
            ("X-XSS-Protection", &config.x_xss_protection),
            ("Referrer-Policy", &config.referrer_policy),
            ("Server", &config.server),
            (
                "Cross-Origin-Embedder-Policy",
                &config.cross_origin_embedder_policy,
            ),
            ("Cross-Origin-Opener-Policy", &config.cross_origin_opener_policy),
            (
                "Cross-Origin-Resource-Policy",
                &config.cross_origin_resource_policy,
            ),
        ] {
            if let Some(value) = value {
                header_text(name, "value", value)?;
                insert(&mut headers, name, value.clone());
            }
        }

        Ok(headers)
    }
}

fn insert(headers: &mut Headers, name: &str, value: String) {
    if !value.is_empty() {
        headers.insert(name.into(), value);
    }
}

fn network_error_logging(config: &NelConfig) -> Result<Option<String>, SecureHeadersError> {
    header_text("NEL", "report-to", &config.report_to)?;
    for (field, fraction) in [
        ("success-fraction", config.success_fraction),
        ("failure-fraction", config.failure_fraction),
    ] {
        if !(0.0..=1.0).contains(&fraction) {
            return Err(invalid("NEL", field));
        }
    }

    let mut fields = IndexMap::new();
    for (name, value) in config.fields() {
        if name != "enable" {
            header_text("NEL", "key", &name)?;
            let json = nel_json_value(&value)?;
            fields.insert(name.replace('-', "_"), json);
        }
    }

    if !config.enable || config.report_to.is_empty() || config.report_to == "0" {
        return Ok(None);
    }

    let fields = fields
        .into_iter()
        .map(|(name, value)| format!("{}:{value}", php_json_string(&name)))
        .collect::<Vec<_>>()
        .join(",");
    Ok(Some(format!("{{{fields}}}")))
}

fn nel_json_value(value: &serde_json::Value) -> Result<String, SecureHeadersError> {
    use serde_json::Value;

    Ok(match value {
        Value::String(value) => {
            header_text("NEL", "value", value)?;
            php_json_string(value)
        }
        Value::Array(values) => {
            let entries = values.iter().map(nel_json_value).collect::<Result<Vec<_>, _>>()?;
            format!("[{}]", entries.join(","))
        }
        Value::Object(values) => {
            let mut entries = Vec::new();
            for (name, value) in values {
                header_text("NEL", "key", name)?;
                entries.push(format!("{}:{}", php_json_string(name), nel_json_value(value)?));
            }
            format!("{{{}}}", entries.join(","))
        }
        Value::Number(number) if number.is_f64() => php_float(number.as_f64().unwrap_or_default()),
        value => value.to_string(),
    })
}

fn php_json_string(value: &str) -> String {
    let mut json = String::from("\"");
    for unit in value.encode_utf16() {
        match unit {
            34 => json.push_str("\\\""),
            47 => json.push_str("\\/"),
            92 => json.push_str("\\\\"),
            32..=126 => json.push(char::from(unit as u8)),
            _ => {
                // Formatting into a String is infallible.
                let _ = write!(json, "\\u{unit:04x}");
            }
        }
    }
    json.push('"');
    json
}

fn php_float(value: f64) -> String {
    if value != 0.0 && !(0.0001..1e17).contains(&value.abs()) {
        let scientific = format!("{value:e}");
        if let Some((mantissa, exponent)) = scientific.split_once('e') {
            let point = if mantissa.contains('.') { "" } else { ".0" };
            let sign = if exponent.starts_with('-') { "" } else { "+" };
            return format!("{mantissa}{point}e{sign}{exponent}");
        }
        scientific
    } else {
        let decimal = value.to_string();
        if decimal.contains('.') {
            decimal
        } else {
            format!("{decimal}.0")
        }
    }
}
