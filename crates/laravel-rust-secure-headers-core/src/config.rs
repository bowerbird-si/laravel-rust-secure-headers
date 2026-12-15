use std::{
    fs::OpenOptions,
    io::{self, Read},
    path::Path,
};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::{CspConfig, SecureHeadersError};

/// Size limit in bytes for Rust's JSON equivalent of PHP `SecureHeaders::fromFile`.
///
/// ```
/// use laravel_rust_secure_headers_core::MAX_CONFIG_FILE_BYTES;
/// assert_eq!(MAX_CONFIG_FILE_BYTES, 1024 * 1024);
/// ```
pub const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Configuration for PHP `SecureHeaders::__construct`.
///
/// `Default` loads the shipped PHP settings. Deserializing JSON uses the keys present
/// in that document, like PHP's constructor, with builder defaults for missing ages.
///
/// ```
/// use laravel_rust_secure_headers_core::{SecureHeaders, SecureHeadersConfig};
///
/// let config = SecureHeadersConfig::default().with_hsts(Default::default());
/// assert!(SecureHeaders::new(config).headers().is_ok());
/// ```
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default = "SecureHeadersConfig::empty", rename_all = "kebab-case")]
#[non_exhaustive]
pub struct SecureHeadersConfig {
    /// PHP `reporting` endpoint names and URLs in emission order.
    #[serde(deserialize_with = "php_object")]
    pub reporting: IndexMap<String, String>,
    /// PHP `csp` settings.
    #[serde(deserialize_with = "php_object")]
    pub csp: CspConfig,
    /// PHP `permissions-policy` settings.
    #[serde(deserialize_with = "php_object")]
    pub permissions_policy: PermissionsPolicyConfig,
    /// PHP `hsts` settings.
    #[serde(deserialize_with = "php_object")]
    pub hsts: HstsConfig,
    /// PHP `expect-ct` settings.
    #[serde(deserialize_with = "php_object")]
    pub expect_ct: ExpectCtConfig,
    /// PHP `clear-site-data` settings.
    #[serde(deserialize_with = "php_object")]
    pub clear_site_data: ClearSiteDataConfig,
    /// PHP `nel` settings.
    #[serde(deserialize_with = "php_object")]
    pub nel: NelConfig,
    /// PHP `x-content-type-options` header value, for example `nosniff`.
    pub x_content_type_options: Option<String>,
    /// PHP `x-dns-prefetch-control` header value, for example `off`.
    pub x_dns_prefetch_control: Option<String>,
    /// PHP `x-download-options` header value, for example `noopen`.
    pub x_download_options: Option<String>,
    /// PHP `x-frame-options` header value, for example `sameorigin`.
    pub x_frame_options: Option<String>,
    /// PHP `x-permitted-cross-domain-policies` header value, for example `none`.
    pub x_permitted_cross_domain_policies: Option<String>,
    /// PHP `x-powered-by` header value, for example `ExampleServer`.
    pub x_powered_by: Option<String>,
    /// PHP legacy `x-power-by` fallback when `x-powered-by` is absent or null.
    pub x_power_by: Option<String>,
    /// PHP `x-xss-protection` header value, for example `0`.
    pub x_xss_protection: Option<String>,
    /// PHP `referrer-policy` header value, for example `no-referrer`.
    pub referrer_policy: Option<String>,
    /// PHP `server` header value, for example `ExampleServer`.
    pub server: Option<String>,
    /// PHP `cross-origin-embedder-policy` header value, for example `require-corp`.
    pub cross_origin_embedder_policy: Option<String>,
    /// PHP `cross-origin-opener-policy` header value, for example `same-origin`.
    pub cross_origin_opener_policy: Option<String>,
    /// PHP `cross-origin-resource-policy` header value, for example `same-site`.
    pub cross_origin_resource_policy: Option<String>,
}

impl Default for SecureHeadersConfig {
    fn default() -> Self {
        Self {
            csp: CspConfig::default(),
            permissions_policy: PermissionsPolicyConfig::default(),
            clear_site_data: ClearSiteDataConfig::default(),
            x_content_type_options: Some("nosniff".into()),
            x_dns_prefetch_control: Some(String::new()),
            x_download_options: Some("noopen".into()),
            x_frame_options: Some("sameorigin".into()),
            x_permitted_cross_domain_policies: Some("none".into()),
            x_powered_by: Some(String::new()),
            x_xss_protection: Some(String::new()),
            referrer_policy: Some("no-referrer".into()),
            server: Some(String::new()),
            cross_origin_embedder_policy: Some("unsafe-none".into()),
            cross_origin_opener_policy: Some("unsafe-none".into()),
            cross_origin_resource_policy: Some("cross-origin".into()),
            ..Self::empty()
        }
    }
}

impl SecureHeadersConfig {
    /// Decode the configuration array passed to PHP `SecureHeaders::__construct`.
    ///
    /// ```
    /// use laravel_rust_secure_headers_core::SecureHeadersConfig;
    /// let config = SecureHeadersConfig::from_json_str(r#"{"server":"Example"}"#)?;
    /// assert_eq!(config.server.as_deref(), Some("Example"));
    /// # Ok::<(), laravel_rust_secure_headers_core::SecureHeadersError>(())
    /// ```
    pub fn from_json_str(input: &str) -> Result<Self, SecureHeadersError> {
        Self::from_json_bytes(input.as_bytes())
    }

    /// Load the configuration used by PHP `SecureHeaders::fromFile` from a regular JSON file.
    ///
    /// Reads at most `MAX_CONFIG_FILE_BYTES + 1` bytes to detect oversized files.
    ///
    /// ```no_run
    /// use laravel_rust_secure_headers_core::SecureHeadersConfig;
    /// let config = SecureHeadersConfig::from_file("secure-headers.json")?;
    /// # Ok::<(), laravel_rust_secure_headers_core::SecureHeadersError>(())
    /// ```
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, SecureHeadersError> {
        let path = path.as_ref();
        let data = read_config_file(path).map_err(|source| {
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
            .and_then(decode_object)
            .map_err(|source| SecureHeadersError::ConfigParse { source })
    }

    /// Start with the same empty configuration as PHP `new SecureHeaders([])`.
    pub fn empty() -> Self {
        Self {
            reporting: IndexMap::new(),
            csp: CspConfig::empty(),
            permissions_policy: PermissionsPolicyConfig {
                enable: false,
                features: IndexMap::new(),
            },
            hsts: HstsConfig::default(),
            expect_ct: ExpectCtConfig::default(),
            clear_site_data: ClearSiteDataConfig {
                enable: false,
                all: false,
                targets: IndexMap::new(),
            },
            nel: NelConfig::default(),
            x_content_type_options: None,
            x_dns_prefetch_control: None,
            x_download_options: None,
            x_frame_options: None,
            x_permitted_cross_domain_policies: None,
            x_powered_by: None,
            x_power_by: None,
            x_xss_protection: None,
            referrer_policy: None,
            server: None,
            cross_origin_embedder_policy: None,
            cross_origin_opener_policy: None,
            cross_origin_resource_policy: None,
        }
    }

    /// Set PHP `csp` settings, for example `with_csp(CspConfig::default())`.
    #[must_use]
    pub fn with_csp(mut self, csp: CspConfig) -> Self {
        self.csp = csp;
        self
    }

    /// Set PHP `hsts` settings, for example `with_hsts(HstsConfig::default())`.
    #[must_use]
    pub fn with_hsts(mut self, hsts: HstsConfig) -> Self {
        self.hsts = hsts;
        self
    }

    /// Insert or replace a PHP `reporting` endpoint, for example `("csp", "https://example.test/csp")`.
    #[must_use]
    pub fn with_reporting_endpoint(mut self, name: impl Into<String>, url: impl Into<String>) -> Self {
        self.reporting.insert(name.into(), url.into());
        self
    }
}

/// PHP `permissions-policy` settings with features in insertion order.
///
/// Use `default().with_feature("camera", PermissionDirective::default())` to disallow camera access.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[non_exhaustive]
pub struct PermissionsPolicyConfig {
    /// Enable PHP `permissions-policy` serialization.
    #[serde(default)]
    pub enable: bool,
    /// PHP feature keys such as `camera` and their allowlists, in insertion order.
    #[serde(flatten, deserialize_with = "php_object_entries")]
    pub features: IndexMap<String, PermissionDirective>,
}

impl Default for PermissionsPolicyConfig {
    fn default() -> Self {
        let features = [
            "accelerometer",
            "ambient-light-sensor",
            "attribution-reporting",
            "autoplay",
            "bluetooth",
            "browsing-topics",
            "camera",
            "compute-pressure",
            "cross-origin-isolated",
            "display-capture",
            "document-domain",
            "encrypted-media",
            "fullscreen",
            "gamepad",
            "geolocation",
            "gyroscope",
            "hid",
            "identity-credentials-get",
            "idle-detection",
            "local-fonts",
            "magnetometer",
            "microphone",
            "midi",
            "otp-credentials",
            "payment",
            "picture-in-picture",
            "publickey-credentials-create",
            "publickey-credentials-get",
            "screen-wake-lock",
            "serial",
            "speaker-selection",
            "storage-access",
            "usb",
            "web-share",
            "window-management",
            "xr-spatial-tracking",
        ]
        .into_iter()
        .map(|name| {
            let all = matches!(
                name,
                "attribution-reporting"
                    | "browsing-topics"
                    | "document-domain"
                    | "picture-in-picture"
                    | "storage-access"
            );
            let policy = PermissionDirective {
                all,
                allow_self: !all,
                ..PermissionDirective::default()
            };
            (name.into(), policy)
        })
        .collect();
        Self {
            enable: true,
            features,
        }
    }
}

impl PermissionsPolicyConfig {
    /// Insert or replace a PHP policy feature, such as `camera`.
    #[must_use]
    pub fn with_feature(mut self, name: impl Into<String>, directive: PermissionDirective) -> Self {
        self.features.insert(name.into(), directive);
        self
    }
}

/// A PHP `permissions-policy` allowlist, such as `camera=(self)`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
#[non_exhaustive]
pub struct PermissionDirective {
    /// PHP `none` flag. Takes precedence over every other option.
    pub none: bool,
    /// PHP `*` flag. Allows every origin.
    #[serde(rename = "*")]
    pub all: bool,
    /// PHP `self` flag. Allows the document's own origin.
    #[serde(rename = "self")]
    pub allow_self: bool,
    /// PHP `origins` list, for example `https://example.test`.
    pub origins: Vec<String>,
}

impl PermissionDirective {
    /// Append to PHP's `origins` list, for example `with_origin("https://example.test")`.
    #[must_use]
    pub fn with_origin(mut self, origin: impl Into<String>) -> Self {
        self.origins.push(origin.into());
        self
    }
}

/// PHP `hsts` settings. Use `default().with_max_age(86_400)` for a one-day policy.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
#[non_exhaustive]
pub struct HstsConfig {
    /// Enable PHP `hsts` serialization.
    pub enable: bool,
    /// PHP `max-age` in seconds. Negative values serialize as zero.
    pub max_age: i64,
    /// PHP `include-sub-domains` flag.
    pub include_sub_domains: bool,
    /// PHP `preload` flag.
    pub preload: bool,
}

impl Default for HstsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            max_age: 31_536_000,
            include_sub_domains: false,
            preload: false,
        }
    }
}

impl HstsConfig {
    /// Set PHP `max-age` in seconds, for example `with_max_age(31_536_000)`.
    #[must_use]
    pub fn with_max_age(mut self, seconds: i64) -> Self {
        self.max_age = seconds;
        self
    }

    /// Check the three preload fields in PHP's `hsts` settings, independently of `enable`.
    ///
    /// For example, `HstsConfig::default().is_preload_eligible()` returns `false`.
    /// TLS certificates, redirects, and HTTPS availability are deployment checks.
    pub fn is_preload_eligible(&self) -> bool {
        self.max_age >= 31_536_000 && self.include_sub_domains && self.preload
    }

    /// Return an error if PHP `hsts` settings fail the preload directive requirements.
    pub fn validate_preload(&self) -> Result<(), SecureHeadersError> {
        if self.is_preload_eligible() {
            Ok(())
        } else {
            Err(SecureHeadersError::HstsPreloadIneligible)
        }
    }
}

/// PHP `expect-ct` settings, including an optional absolute reporting URL.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, rename_all = "kebab-case")]
#[non_exhaustive]
pub struct ExpectCtConfig {
    /// Enable PHP `expect-ct` serialization.
    pub enable: bool,
    /// PHP `max-age` in seconds. Negative values serialize as zero.
    pub max_age: i64,
    /// PHP `enforce` flag.
    pub enforce: bool,
    /// PHP `report-uri`, for example `https://example.test/ct`.
    pub report_uri: Option<String>,
}

impl Default for ExpectCtConfig {
    fn default() -> Self {
        Self {
            enable: false,
            max_age: 2_147_483_648,
            enforce: false,
            report_uri: None,
        }
    }
}

impl ExpectCtConfig {
    /// Set PHP `report-uri`, for example `with_report_uri("https://example.test/ct")`.
    #[must_use]
    pub fn with_report_uri(mut self, uri: impl Into<String>) -> Self {
        self.report_uri = Some(uri.into());
        self
    }
}

pub(crate) const CLEAR_TARGETS: &[&str] =
    &["cache", "clientHints", "cookies", "storage", "executionContexts"];

/// PHP `clear-site-data` settings. Use `with_target("cookies", true)` to select cookies.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[non_exhaustive]
pub struct ClearSiteDataConfig {
    /// Enable PHP `clear-site-data` serialization.
    #[serde(default)]
    pub enable: bool,
    /// PHP `all` flag, which serializes as `"*"`.
    #[serde(default)]
    pub all: bool,
    /// PHP target flags, such as `cookies`, in insertion order.
    #[serde(flatten)]
    pub targets: IndexMap<String, bool>,
}

impl Default for ClearSiteDataConfig {
    fn default() -> Self {
        Self {
            enable: false,
            all: false,
            targets: CLEAR_TARGETS.iter().map(|&name| (name.into(), true)).collect(),
        }
    }
}

impl ClearSiteDataConfig {
    /// Set a PHP target flag, for example `with_target("storage", false)`.
    #[must_use]
    pub fn with_target(mut self, name: impl Into<String>, enabled: bool) -> Self {
        self.targets.insert(name.into(), enabled);
        self
    }
}

/// PHP `nel` settings for Network Error Logging.
///
/// JSON configs preserve the configured keys and their order. A value created with
/// `NelConfig::default()` includes every key from the shipped PHP configuration.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct NelConfig {
    /// Enable PHP `nel` serialization.
    pub enable: bool,
    /// PHP `report-to` endpoint name, for example `nel`.
    pub report_to: String,
    /// PHP `max-age` in seconds.
    pub max_age: i64,
    /// PHP `include-subdomains` flag.
    pub include_subdomains: bool,
    /// PHP `success-fraction`, for example `0.0`.
    pub success_fraction: f64,
    /// PHP `failure-fraction`, for example `1.0`.
    pub failure_fraction: f64,
    configured: Option<IndexMap<String, Value>>,
}

impl Default for NelConfig {
    fn default() -> Self {
        Self {
            enable: false,
            report_to: String::new(),
            max_age: 86_400,
            include_subdomains: false,
            success_fraction: 0.0,
            failure_fraction: 1.0,
            configured: None,
        }
    }
}

impl NelConfig {
    /// Set PHP `report-to`, for example `with_report_to("nel")`.
    #[must_use]
    pub fn with_report_to(mut self, endpoint: impl Into<String>) -> Self {
        self.report_to = endpoint.into();
        self
    }

    fn known_fields(&self) -> [(&'static str, Value); 6] {
        [
            ("enable", self.enable.into()),
            ("report-to", self.report_to.clone().into()),
            ("max-age", self.max_age.into()),
            ("include-subdomains", self.include_subdomains.into()),
            ("success-fraction", self.success_fraction.into()),
            ("failure-fraction", self.failure_fraction.into()),
        ]
    }

    pub(crate) fn fields(&self) -> IndexMap<String, Value> {
        let known = self.known_fields();
        let Some(configured) = &self.configured else {
            return known
                .into_iter()
                .map(|(key, value)| (key.into(), value))
                .collect();
        };

        let mut fields = configured.clone();
        let defaults = Self::default().known_fields();
        for ((key, current), (_, default)) in known.into_iter().zip(defaults) {
            if let Some(value) = fields.get_mut(key) {
                // Preserve both integer and floating-point representations of fractions.
                if !matches!(key, "success-fraction" | "failure-fraction")
                    || value.as_f64() != current.as_f64()
                {
                    *value = current;
                }
            } else if current != default {
                fields.insert(key.into(), current);
            }
        }
        fields
    }
}

impl Serialize for NelConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.fields().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for NelConfig {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields = IndexMap::<String, Value>::deserialize(deserializer)?;
        let mut config = Self::default();
        for (key, value) in &fields {
            match key.as_str() {
                "enable" => config.enable = nel_field::<_, D::Error>(value)?,
                "report-to" => config.report_to = nel_field::<_, D::Error>(value)?,
                "max-age" => config.max_age = nel_field::<_, D::Error>(value)?,
                "include-subdomains" => config.include_subdomains = nel_field::<_, D::Error>(value)?,
                "success-fraction" => config.success_fraction = nel_field::<_, D::Error>(value)?,
                "failure-fraction" => config.failure_fraction = nel_field::<_, D::Error>(value)?,
                _ => {}
            }
        }
        config.configured = Some(fields);
        Ok(config)
    }
}

fn nel_field<T: DeserializeOwned, E: serde::de::Error>(value: &Value) -> Result<T, E> {
    T::deserialize(value).map_err(E::custom)
}

fn read_config_file(path: &Path) -> io::Result<Vec<u8>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK);
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "configuration path must be a regular file",
        ));
    }
    let mut data = Vec::new();
    file.take(MAX_CONFIG_FILE_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "configuration file exceeds maximum size",
        ));
    }
    Ok(data)
}

pub(crate) fn php_object<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let value = Value::deserialize(deserializer)?;
    decode_object(value).map_err(serde::de::Error::custom)
}

pub(crate) fn php_object_entries<'de, D, T>(deserializer: D) -> Result<IndexMap<String, T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    let entries = IndexMap::<String, Value>::deserialize(deserializer)?;
    entries
        .into_iter()
        .map(|(key, value)| {
            decode_object(value)
                .map(|value| (key, value))
                .map_err(serde::de::Error::custom)
        })
        .collect()
}

pub(crate) fn decode_object<T: DeserializeOwned>(value: Value) -> Result<T, serde_json::Error> {
    match value {
        Value::Array(values) if values.is_empty() => {
            serde_json::from_value(Value::Object(Default::default()))
        }
        value @ Value::Object(_) => serde_json::from_value(value),
        _ => Err(serde::de::Error::custom(
            "expected a configuration object or an empty array",
        )),
    }
}
