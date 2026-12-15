use crate::config::{CLEAR_TARGETS, PermissionDirective};
use crate::validation::{header_text, key, no_spaces, quoted, valid_url};
use crate::{ClearSiteDataConfig, ExpectCtConfig, HstsConfig, PermissionsPolicyConfig, SecureHeadersError};

/// Builds the value from PHP `StrictTransportSecurityBuilder::get`.
pub struct StrictTransportSecurityBuilder<'a> {
    config: &'a HstsConfig,
}

impl<'a> StrictTransportSecurityBuilder<'a> {
    /// Borrow PHP `hsts` settings, for example `new(&HstsConfig::default())`.
    pub fn new(config: &'a HstsConfig) -> Self {
        Self { config }
    }

    /// Build PHP's HSTS value, for example `max-age=31536000; includeSubDomains`.
    pub fn get(&self) -> String {
        let config = self.config;
        let mut value = format!("max-age={}", config.max_age.max(0));
        if config.include_sub_domains {
            value.push_str("; includeSubDomains");
        }
        if config.preload {
            value.push_str("; preload");
        }
        value
    }
}

/// Builds the value from PHP `ExpectCertificateTransparencyBuilder::get`.
pub struct ExpectCertificateTransparencyBuilder<'a> {
    config: &'a ExpectCtConfig,
}

impl<'a> ExpectCertificateTransparencyBuilder<'a> {
    /// Borrow PHP `expect-ct` settings, for example `new(&ExpectCtConfig::default())`.
    pub fn new(config: &'a ExpectCtConfig) -> Self {
        Self { config }
    }

    /// Build PHP's Expect-CT value, for example `max-age=86400, enforce`.
    pub fn get(&self) -> Result<String, SecureHeadersError> {
        let config = self.config;
        let mut value = format!("max-age={}", config.max_age.max(0));
        if config.enforce {
            value.push_str(", enforce");
        }
        if let Some(uri) = &config.report_uri {
            quoted("Expect-CT", "report-uri", uri)?;
            no_spaces("Expect-CT", "report-uri", uri)?;
            if valid_url(uri) {
                value.push_str(&format!(", report-uri=\"{uri}\""));
            }
        }
        Ok(value)
    }
}

/// Builds the value from PHP `ClearSiteDataBuilder::get`.
pub struct ClearSiteDataBuilder<'a> {
    config: &'a ClearSiteDataConfig,
}

impl<'a> ClearSiteDataBuilder<'a> {
    /// Borrow PHP `clear-site-data` settings, for example `new(&ClearSiteDataConfig::default())`.
    pub fn new(config: &'a ClearSiteDataConfig) -> Self {
        Self { config }
    }

    /// Build PHP's Clear-Site-Data value, for example `"cache", "cookies"`.
    pub fn get(&self) -> Result<String, SecureHeadersError> {
        let mut targets = Vec::new();
        for (name, &enabled) in &self.config.targets {
            header_text("Clear-Site-Data", "target", name)?;
            if enabled && CLEAR_TARGETS.contains(&name.as_str()) {
                targets.push(format!("\"{name}\""));
            }
        }
        Ok(if self.config.all {
            "\"*\"".into()
        } else {
            targets.join(", ")
        })
    }
}

/// Builds the value from PHP `PermissionsPolicyBuilder::get`.
pub struct PermissionsPolicyBuilder<'a> {
    config: &'a PermissionsPolicyConfig,
}

impl<'a> PermissionsPolicyBuilder<'a> {
    /// Borrow PHP `permissions-policy` settings, for example `new(&PermissionsPolicyConfig::default())`.
    pub fn new(config: &'a PermissionsPolicyConfig) -> Self {
        Self { config }
    }

    /// Build PHP's Permissions-Policy value, for example `camera=(), fullscreen=*`.
    pub fn get(&self) -> Result<String, SecureHeadersError> {
        let mut features = Vec::new();
        for (name, policy) in &self.config.features {
            if name == "enable" {
                continue;
            }

            key("Permissions-Policy", "feature name", name)?;
            features.push(format!("{name}={}", permission_sources(policy)?));
        }
        Ok(features.join(", "))
    }
}

fn permission_sources(policy: &PermissionDirective) -> Result<String, SecureHeadersError> {
    let mut origins = Vec::new();
    if policy.allow_self {
        origins.push("self".into());
    }
    for origin in &policy.origins {
        quoted("Permissions-Policy", "origins", origin)?;
        let origin = origin.trim_matches(' ');
        if valid_url(origin) {
            origins.push(format!("\"{origin}\""));
        }
    }

    Ok(if policy.none {
        "()".into()
    } else if policy.all {
        "*".into()
    } else {
        format!("({})", origins.join(" "))
    })
}
