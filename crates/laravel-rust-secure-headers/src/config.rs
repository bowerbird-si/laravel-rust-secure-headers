use std::path::PathBuf;

use laravel::config::Section;

use crate::{AdapterError, SecureHeaders, SecureHeadersConfig, middleware::http_headers};

/// The PHP `secure-headers` configuration as a Laravel for Rust section.
///
/// A JSON file replaces the programmatic `headers` configuration when set.
/// Environment overrides are then applied to the selected configuration.
/// Laravel treats empty environment variables as unset. To omit a header by giving
/// it an empty value, set that value in JSON or in this section from Rust code.
///
/// ```
/// use laravel_rust_secure_headers::SecureHeadersSection;
/// let mut section = SecureHeadersSection::default();
/// section.headers.hsts.enable = true;
/// section.validate()?;
/// # Ok::<(), laravel_rust_secure_headers::AdapterError>(())
/// ```
#[derive(Clone, Debug, Section)]
#[non_exhaustive]
pub struct SecureHeadersSection {
    /// JSON equivalent of the PHP configuration file.
    #[env("SECURE_HEADERS_CONFIG_FILE")]
    pub config_file: Option<PathBuf>,
    /// Programmatic equivalent of PHP's `secure-headers` configuration array.
    pub headers: SecureHeadersConfig,
    /// Keep app-set values for emitted headers. The PHP middleware replaces them by default.
    #[env("SECURE_HEADERS_PRESERVE_EXISTING")]
    pub preserve_existing: bool,
    /// Override PHP's `hsts.enable` setting.
    #[env("SECURE_HEADERS_HSTS_ENABLE")]
    pub hsts_enable: Option<bool>,
    /// Override PHP's `csp.enable` setting.
    #[env("SECURE_HEADERS_CSP_ENABLE")]
    pub csp_enable: Option<bool>,
    /// Override PHP's `csp.report-only` setting.
    #[env("SECURE_HEADERS_CSP_REPORT_ONLY")]
    pub csp_report_only: Option<bool>,
    /// Override PHP's `permissions-policy.enable` setting.
    #[env("SECURE_HEADERS_PERMISSIONS_POLICY_ENABLE")]
    pub permissions_policy_enable: Option<bool>,
    /// Override PHP's `server` value. An empty string omits the header.
    #[env("SECURE_HEADERS_SERVER")]
    pub server: Option<String>,
    /// Override PHP's `x-powered-by` value. An empty string omits the header.
    #[env("SECURE_HEADERS_X_POWERED_BY")]
    pub x_powered_by: Option<String>,
    /// Override PHP's `x-frame-options` value.
    #[env("SECURE_HEADERS_X_FRAME_OPTIONS")]
    pub x_frame_options: Option<String>,
    /// Override PHP's `referrer-policy` value.
    #[env("SECURE_HEADERS_REFERRER_POLICY")]
    pub referrer_policy: Option<String>,
}

impl SecureHeadersSection {
    /// Resolve the configuration equivalent to PHP `config('secure-headers')`.
    ///
    /// ```
    /// use laravel_rust_secure_headers::SecureHeadersSection;
    /// assert!(!SecureHeadersSection::default().resolve_config()?.hsts.enable);
    /// # Ok::<(), laravel_rust_secure_headers::AdapterError>(())
    /// ```
    pub fn resolve_config(&self) -> Result<SecureHeadersConfig, AdapterError> {
        let mut headers = match &self.config_file {
            Some(path) => SecureHeadersConfig::from_file(path)?,
            None => self.headers.clone(),
        };
        headers.hsts.enable = self.hsts_enable.unwrap_or(headers.hsts.enable);
        headers.csp.enable = self.csp_enable.unwrap_or(headers.csp.enable);
        headers.csp.report_only = self.csp_report_only.unwrap_or(headers.csp.report_only);
        headers.permissions_policy.enable = self
            .permissions_policy_enable
            .unwrap_or(headers.permissions_policy.enable);
        for (field, value) in [
            (&mut headers.server, &self.server),
            (&mut headers.x_powered_by, &self.x_powered_by),
            (&mut headers.x_frame_options, &self.x_frame_options),
            (&mut headers.referrer_policy, &self.referrer_policy),
        ] {
            if value.is_some() {
                field.clone_from(value);
            }
        }
        Ok(headers)
    }

    /// Check the configuration file and values emitted by PHP's `SecureHeaders::headers()`.
    ///
    /// ```
    /// use laravel_rust_secure_headers::SecureHeadersSection;
    /// let mut section = SecureHeadersSection::default();
    /// section.server = Some("invalid\r\nvalue".into());
    /// assert!(section.validate().is_err());
    /// ```
    pub fn validate(&self) -> Result<(), AdapterError> {
        self.serializer().map(|_| ())
    }

    pub(crate) fn serializer(&self) -> Result<SecureHeaders, AdapterError> {
        let serializer = SecureHeaders::new(self.resolve_config()?);
        http_headers(serializer.headers()?).try_for_each(|header| header.map(|_| ()))?;
        Ok(serializer)
    }
}
