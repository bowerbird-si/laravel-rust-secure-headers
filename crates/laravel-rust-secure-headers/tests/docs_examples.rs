//! Compile- and run-checks the Rust recipes published in `docs/cookbook.md` and `docs/home.toml`.

#![allow(clippy::unwrap_used, reason = "test assertions")]

use laravel::axum::http::header::{HeaderName, HeaderValue};
use laravel::axum::response::{IntoResponse, Response};
use laravel::foundation::Application;
use laravel::http::Request;
use laravel::testing::MakesHttpRequests;
use laravel_rust_secure_headers::{
    AdapterError, CspDirective, CspNonces, FixedNonceGenerator, NonceStore, NonceTarget, SecureHeaders,
    SecureHeadersConfig, SecureHeadersError, SecureHeadersMiddleware, SecureHeadersSection,
    SecureHeadersServiceProvider, csp_nonce_script, csp_nonce_style,
};

#[test]
fn cookbook_hsts_preload_verification_compiles_and_passes() -> Result<(), SecureHeadersError> {
    let mut config = SecureHeadersConfig::default();
    config.hsts.enable = true;
    config.hsts.max_age = 63_072_000;
    config.hsts.include_sub_domains = true;
    config.hsts.preload = true;

    config.hsts.validate_preload()?;
    config.hsts.enable = false;
    assert!(config.hsts.is_preload_eligible());
    config.hsts.enable = true;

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
            HeaderName::from_static("content-security-policy"),
            HeaderValue::from_static("frame-ancestors 'self' https://partner.example.test"),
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
        widget.header("content-security-policy"),
        Some("frame-ancestors 'self' https://partner.example.test")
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

#[tokio::test]
async fn spawned_task_scopes_the_request_nonces() {
    async fn page(request: Request) -> laravel::Result<String> {
        let Some(nonces) = request.extension::<CspNonces>().cloned() else {
            return Err(AdapterError::MissingRequestNonceScope.into());
        };
        let nonce = tokio::spawn(async move {
            assert!(matches!(
                csp_nonce_script(),
                Err(AdapterError::MissingRequestNonceScope)
            ));
            let nonce = nonces.scope(async { csp_nonce_script() }).await?;
            assert_eq!(nonces.store_arc().nonces(NonceTarget::Script), [nonce.as_str()]);
            assert!(matches!(
                csp_nonce_script(),
                Err(AdapterError::MissingRequestNonceScope)
            ));
            Ok::<_, AdapterError>(nonce)
        })
        .await??;

        Ok(format!(r#"<script nonce="{nonce}"></script>"#))
    }

    let app = Application::configure()
        .with_providers(|providers| {
            providers.add(SecureHeadersServiceProvider);
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route.get("/", page).middleware(
                    SecureHeadersMiddleware::new().with_nonce_generator(FixedNonceGenerator::new("dGVzdA==")),
                );
            });
        })
        .create();

    let response = app.get("/").await;
    response.assert_ok();
    assert_eq!(response.text(), r#"<script nonce="dGVzdA=="></script>"#);
    assert_eq!(
        response.header("content-security-policy"),
        Some("script-src 'nonce-dGVzdA=='")
    );
}
