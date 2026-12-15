//! Compile- and run-checks the Rust recipes published in `docs/cookbook.md` and `docs/home.toml`.

#![allow(clippy::unwrap_used, reason = "test assertions")]

use laravel::axum::http::header::{HeaderName, HeaderValue};
use laravel::axum::response::{IntoResponse, Response};
use laravel::foundation::Application;
use laravel::testing::MakesHttpRequests;
use laravel_rust_secure_headers::{
    CspDirective, FixedNonceGenerator, NonceStore, NonceTarget, SecureHeaders, SecureHeadersConfig,
    SecureHeadersError, SecureHeadersMiddleware, SecureHeadersSection, SecureHeadersServiceProvider,
    csp_nonce_script, csp_nonce_style,
};

#[test]
fn cookbook_hsts_preload_verification_compiles_and_passes() -> Result<(), SecureHeadersError> {
    let mut config = SecureHeadersConfig::default();
    config.hsts.enable = true;
    config.hsts.max_age = 63_072_000;
    config.hsts.include_sub_domains = true;
    config.hsts.preload = true;

    config.hsts.validate_preload()?;
    let serializer = SecureHeaders::new(config);
    assert_eq!(
        serializer.headers()?["Strict-Transport-Security"],
        "max-age=63072000; includeSubDomains; preload"
    );
    Ok(())
}

#[test]
fn cookbook_standalone_core_usage_compiles_and_passes() -> Result<(), SecureHeadersError> {
    let mut config = SecureHeadersConfig::default();
    config.csp.upgrade_insecure_requests = true;

    let serializer = SecureHeaders::new(config);
    let request_nonces = NonceStore::default();
    let script_nonce = request_nonces.generate(NonceTarget::Script)?;

    let headers = serializer.headers_with_nonces(&request_nonces)?;
    assert_eq!(
        headers["Content-Security-Policy"],
        format!("script-src 'nonce-{script_nonce}'; upgrade-insecure-requests")
    );
    Ok(())
}

#[tokio::test]
async fn cookbook_preserve_existing_and_handler_nonces_work_end_to_end() {
    async fn embed_widget() -> Response {
        let mut response = "<div>widget</div>".into_response();
        response.headers_mut().insert(
            HeaderName::from_static("x-frame-options"),
            HeaderValue::from_static("ALLOW-FROM https://partner.example.test"),
        );
        response
    }

    async fn page() -> laravel::Result<String> {
        let script = csp_nonce_script()?;
        let style = csp_nonce_style()?;
        Ok(format!("{script}|{style}"))
    }

    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(SecureHeadersServiceProvider);
        })
        .with_config(|config, _| {
            if let Some(section) = config.get_mut::<SecureHeadersSection>() {
                let mut headers = SecureHeadersConfig::default();
                headers.csp = headers
                    .csp
                    .with_directive("base-uri", CspDirective::default().with_keyword("self", true))
                    .with_directive("object-src", {
                        let mut d = CspDirective::default();
                        d.none = true;
                        d
                    })
                    .with_directive(
                        "script-src",
                        CspDirective::default().with_keyword("strict-dynamic", true),
                    );
                section.headers = headers;
            }
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .get("/widget", embed_widget)
                    .middleware(SecureHeadersMiddleware::new().preserve_existing(true));
                route.get("/page", page).middleware(
                    SecureHeadersMiddleware::new().with_nonce_generator(FixedNonceGenerator::new("dGVzdA==")),
                );
            });
        })
        .create();

    let widget = app.get("/widget").await;
    widget.assert_ok();
    assert_eq!(
        widget.header("x-frame-options"),
        Some("ALLOW-FROM https://partner.example.test")
    );
    assert_eq!(widget.header("x-content-type-options"), Some("nosniff"));

    let page_resp = app.get("/page").await;
    page_resp.assert_ok();
    assert_eq!(page_resp.text(), "dGVzdA==|dGVzdA==");
    assert_eq!(
        page_resp.header("content-security-policy"),
        Some(
            "base-uri 'self'; object-src 'none'; script-src 'strict-dynamic' 'nonce-dGVzdA=='; style-src 'nonce-dGVzdA=='"
        )
    );
}
