//! Laravel HTTP and provider integration tests.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "test setup must succeed")]

use std::sync::Arc;
use std::time::Duration;

use laravel::axum::body::Body;
use laravel::axum::http::HeaderValue;
use laravel::foundation::{Application, ApplicationBuilder};
use laravel::http::{Request, Response, header};
use laravel::testing::MakesHttpRequests;
use laravel_rust_secure_headers::{
    AdapterError, CspDirective, CspNonces, FixedNonceGenerator, NonceTarget, SecureHeaders,
    SecureHeadersMiddleware, SecureHeadersSection, SecureHeadersServiceProvider, csp_nonce, csp_nonce_script,
    csp_nonce_style, remove_csp_nonce,
};
use serde_json::Value;
use tokio::sync::Barrier;

fn test_app(dir: &tempfile::TempDir) -> ApplicationBuilder {
    Application::configure()
        .for_testing(dir.path())
        .with_providers(|providers| {
            providers.add(SecureHeadersServiceProvider);
        })
}

#[tokio::test]
async fn default_headers_match_php_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(&dir)
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .get("/", || async { "hello" })
                    .middleware(SecureHeadersMiddleware::new());
            });
        })
        .create();

    let response = app.get("/").await;
    response.assert_ok();
    let fixtures: Value =
        serde_json::from_str(include_str!("../../../conformance/fixtures/headers.json")).unwrap();
    let default_case = fixtures["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == "headers-shipped-defaults")
        .unwrap();
    let expected: Vec<(String, String)> =
        serde_json::from_value(default_case["out"]["entries"].clone()).unwrap();
    let first: Arc<SecureHeaders> = app.resolve::<SecureHeaders>().await.into();
    let second: Arc<SecureHeaders> = app.resolve::<SecureHeaders>().await.into();
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(first.headers().unwrap().len(), expected.len());
    for (name, value) in expected {
        assert_eq!(response.headers()[&name].as_bytes(), value.as_bytes(), "{name}");
    }
    assert!(response.header("content-security-policy").is_none());
    assert_eq!(response.text(), "hello");
}

async fn download() -> Response {
    let mut response = Response::new(Body::from("report\0data"));
    let headers = response.headers_mut();
    for (name, value) in [
        (header::CONTENT_TYPE, "application/octet-stream"),
        (header::CONTENT_DISPOSITION, "attachment; filename=\"report.bin\""),
        (header::CACHE_CONTROL, "private, no-store"),
        (header::SERVER, "application-server"),
        (
            header::HeaderName::from_static("x-powered-by"),
            "application-framework",
        ),
        (header::X_FRAME_OPTIONS, "deny"),
        (header::HeaderName::from_static("x-custom"), "custom"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    headers.append(header::SET_COOKIE, HeaderValue::from_static("one=1; Path=/"));
    headers.append(header::SET_COOKIE, HeaderValue::from_static("two=2; Path=/"));
    response
}

#[tokio::test]
async fn download_preserves_unrelated_headers_and_respects_replacement_mode() {
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(&dir)
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .get("/replace", download)
                    .middleware(SecureHeadersMiddleware::new());
                route
                    .get("/preserve", download)
                    .middleware(SecureHeadersMiddleware::new().preserve_existing(true));
            });
        })
        .create();

    for (path, frame_options) in [("/replace", "sameorigin"), ("/preserve", "deny")] {
        let response = app.get(path).await;
        response.assert_ok();
        for (name, value) in [
            ("content-type", "application/octet-stream"),
            ("content-disposition", "attachment; filename=\"report.bin\""),
            ("cache-control", "private, no-store"),
            ("x-custom", "custom"),
            ("server", "application-server"),
            ("x-powered-by", "application-framework"),
            ("x-content-type-options", "nosniff"),
            ("x-frame-options", frame_options),
        ] {
            assert_eq!(response.header(name), Some(value));
        }
        let cookies: Vec<_> = response.headers().get_all(header::SET_COOKIE).iter().collect();
        assert_eq!(cookies, ["one=1; Path=/", "two=2; Path=/"]);
        assert_eq!(response.text().as_bytes(), b"report\0data");
    }
}

#[tokio::test]
async fn provider_loads_json_and_environment_overrides() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("headers.json");
    std::fs::write(
        &path,
        r#"{"x-frame-options":"sameorigin","referrer-policy":"origin","x-powered-by":"from-file"}"#,
    )
    .unwrap();
    let app = test_app(&dir)
        .with_env("SECURE_HEADERS_CONFIG_FILE", path.to_str().unwrap())
        .with_envs([
            ("SECURE_HEADERS_HSTS_ENABLE", "true"),
            ("SECURE_HEADERS_CSP_ENABLE", "true"),
            ("SECURE_HEADERS_CSP_REPORT_ONLY", "true"),
            ("SECURE_HEADERS_PERMISSIONS_POLICY_ENABLE", "false"),
            ("SECURE_HEADERS_PRESERVE_EXISTING", "true"),
            ("SECURE_HEADERS_X_FRAME_OPTIONS", "sameorigin"),
            ("SECURE_HEADERS_REFERRER_POLICY", "no-referrer"),
            ("SECURE_HEADERS_SERVER", "from-env"),
            ("SECURE_HEADERS_X_POWERED_BY", "also-from-env"),
        ])
        .with_config(|config, _| {
            config.get_mut::<SecureHeadersSection>().unwrap().headers.server = Some("programmatic".into());
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .get("/", || async {
                        csp_nonce_script().unwrap();
                        ([(header::X_FRAME_OPTIONS, "deny")], "ok")
                    })
                    .middleware(SecureHeadersMiddleware::new());
            });
        })
        .create();

    app.boot().await.unwrap();
    let config = app
        .config()
        .get::<SecureHeadersSection>()
        .unwrap()
        .resolve_config()
        .unwrap();
    assert!(config.hsts.enable);
    assert!(config.csp.enable);
    assert!(config.csp.report_only);
    assert!(!config.permissions_policy.enable);
    assert_eq!(config.x_powered_by.as_deref(), Some("also-from-env"));
    let response = app.get("/").await;
    response.assert_ok();
    assert_eq!(response.header("server"), Some("from-env"));
    assert_eq!(response.header("referrer-policy"), Some("no-referrer"));
    assert_eq!(response.header("x-frame-options"), Some("deny"));
    assert!(response.header("content-security-policy").is_none());
    assert!(
        response
            .header("content-security-policy-report-only")
            .unwrap()
            .contains("script-src 'nonce-")
    );
    assert_eq!(response.header("x-powered-by"), Some("also-from-env"));
    assert!(response.header("permissions-policy").is_none());
}

#[tokio::test]
async fn provider_rejects_invalid_configuration_at_boot() {
    let dir = tempfile::tempdir().unwrap();
    let missing = test_app(&dir)
        .with_env(
            "SECURE_HEADERS_CONFIG_FILE",
            dir.path().join("missing.json").to_str().unwrap(),
        )
        .create();
    assert!(format!("{:#}", missing.boot().await.unwrap_err()).contains("does not exist"));

    let dir = tempfile::tempdir().unwrap();
    let invalid_header = test_app(&dir)
        .with_config(|config, _| {
            let section = config.get_mut::<SecureHeadersSection>().unwrap();
            section.headers.server = Some("invalid\r\nvalue".into());
        })
        .create();
    assert!(format!("{:#}", invalid_header.boot().await.unwrap_err()).contains("invalid Server header"));

    let dir = tempfile::tempdir().unwrap();
    let invalid_csp = test_app(&dir)
        .with_config(|config, _| {
            let section = config.get_mut::<SecureHeadersSection>().unwrap();
            section.headers.csp.enable = true;
            section.headers.csp.directives.insert(
                "script-src".into(),
                CspDirective::default().with_source("example.com; style-src *"),
            );
        })
        .create();
    assert!(
        format!("{:#}", invalid_csp.boot().await.unwrap_err())
            .contains("invalid Content-Security-Policy header")
    );
}

#[tokio::test]
async fn request_extension_and_helpers_share_a_fixed_nonce_store() {
    const NONCE: &str = "dGVzdA==";
    let dir = tempfile::tempdir().unwrap();
    let app = test_app(&dir)
        .with_config(|config, _| {
            config
                .get_mut::<SecureHeadersSection>()
                .unwrap()
                .headers
                .csp
                .enable = true;
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .get("/", |request: Request| async move {
                        let nonces = request.extension::<CspNonces>().unwrap();
                        assert_eq!(nonces.script().unwrap(), NONCE);
                        assert_eq!(nonces.style().unwrap(), NONCE);
                        nonces.add(NonceTarget::Script, "cmVtb3Zl").unwrap();
                        remove_csp_nonce(Some(NonceTarget::Script), Some("cmVtb3Zl")).unwrap();
                        nonces.add(NonceTarget::Style, "c3R5bGU=").unwrap();
                        nonces.remove(Some(NonceTarget::Style), Some("c3R5bGU="));
                        let script = csp_nonce(NonceTarget::Script).unwrap();
                        let style = csp_nonce_style().unwrap();
                        assert_eq!(nonces.nonces(NonceTarget::Script), [script.as_str()]);
                        assert_eq!(nonces.store().nonces(NonceTarget::Style), [style.as_str()]);
                        format!("{script} {style}")
                    })
                    .middleware(
                        SecureHeadersMiddleware::new().with_nonce_generator(FixedNonceGenerator::new(NONCE)),
                    );
            });
        })
        .create();

    let response = app.get("/").await;
    response.assert_ok();
    assert_eq!(response.text(), format!("{NONCE} {NONCE}"));
    let csp = response.header("content-security-policy").unwrap();
    assert!(csp.contains(&format!("script-src 'nonce-{NONCE}'")));
    assert!(csp.contains(&format!("style-src 'nonce-{NONCE}'")));
    assert!(!csp.contains("cmVtb3Zl"));
    assert!(!csp.contains("c3R5bGU="));
    assert!(matches!(
        csp_nonce_script(),
        Err(AdapterError::MissingRequestNonceScope)
    ));
}

#[tokio::test]
async fn concurrent_requests_keep_their_nonces_isolated() {
    let dir = tempfile::tempdir().unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let app = Application::configure()
        .for_testing(dir.path())
        .with_routing(move |routes, _| {
            let mut config = laravel_rust_secure_headers::SecureHeadersConfig::empty();
            config.csp.enable = true;
            routes.routes(|route| {
                route
                    .get("/", move |request: Request| {
                        let barrier = Arc::clone(&barrier);
                        async move {
                            let script = csp_nonce_script().unwrap();
                            barrier.wait().await;
                            let style = csp_nonce_style().unwrap();
                            let nonces = request.extension::<CspNonces>().unwrap();
                            assert_eq!(nonces.nonces(NonceTarget::Script), [script.as_str()]);
                            assert_eq!(nonces.nonces(NonceTarget::Style), [style.as_str()]);
                            format!("{script} {style}")
                        }
                    })
                    .middleware(SecureHeadersMiddleware::with_config(config));
            });
        })
        .create();

    app.boot().await.unwrap();
    let (a, b) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(app.get("/"), app.get("/"))
    })
    .await
    .expect("both requests reached the handler");
    a.assert_ok();
    b.assert_ok();
    for (own, other) in [(&a, &b), (&b, &a)] {
        let (script, style) = own
            .text()
            .split_once(' ')
            .map(|(s, t)| (s.to_owned(), t.to_owned()))
            .unwrap();
        let csp = own.header("content-security-policy").unwrap();
        assert_eq!(
            csp,
            format!("script-src 'nonce-{script}'; style-src 'nonce-{style}'")
        );
        assert!(
            other
                .text()
                .split_whitespace()
                .all(|nonce| nonce != script && nonce != style)
        );
    }
}

#[test]
fn nonce_helpers_require_a_request_scope() {
    assert!(matches!(
        csp_nonce(NonceTarget::Script),
        Err(AdapterError::MissingRequestNonceScope)
    ));
    assert!(matches!(
        csp_nonce_style(),
        Err(AdapterError::MissingRequestNonceScope)
    ));
    assert!(matches!(
        remove_csp_nonce(None, None),
        Err(AdapterError::MissingRequestNonceScope)
    ));
}
