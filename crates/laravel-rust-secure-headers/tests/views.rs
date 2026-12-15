//! View helpers share the response's CSP nonce store.

#![cfg(any(feature = "oxblade", feature = "minijinja"))]
#![allow(clippy::unwrap_used, reason = "test setup must succeed")]

use std::sync::Arc;

use laravel::axum::response::Html;
use laravel::foundation::{Application, ApplicationBuilder};
use laravel::testing::MakesHttpRequests;
use laravel::view::view;
use laravel_rust_secure_headers::{
    FixedNonceGenerator, NonceStore, SecureHeadersMiddleware, SecureHeadersSection,
    SecureHeadersServiceProvider, scope_nonces,
};

const NONCE: &str = "/+8=";
const TEMPLATE: &str =
    r#"<script nonce="{{ csp_nonce() }}"></script><style nonce="{{ csp_nonce('style') }}"></style>"#;
const EXPECTED: &str = r#"<script nonce="/+8="></script><style nonce="/+8="></style>"#;

async fn assert_provider_view(dir: &tempfile::TempDir, builder: ApplicationBuilder, extension: &'static str) {
    let directory = dir.path().join("resources/views");
    std::fs::create_dir_all(&directory).unwrap();
    let name = format!("page.{extension}");
    std::fs::write(directory.join(&name), TEMPLATE).unwrap();

    let app = builder
        .with_config(|config, _| {
            let section = config.get_mut::<SecureHeadersSection>().unwrap();
            section.headers = laravel_rust_secure_headers::SecureHeadersConfig::empty();
            section.headers.csp.enable = true;
        })
        .with_routing(move |routes, _| {
            routes.routes(|route| {
                route
                    .get("/", move || {
                        let name = name.clone();
                        async move { Html(view(&name, ()).render().unwrap().into_string()) }
                    })
                    .middleware(
                        SecureHeadersMiddleware::new().with_nonce_generator(FixedNonceGenerator::new(NONCE)),
                    );
            });
        })
        .create();

    let response = app.get("/").await;
    response.assert_ok();
    assert_eq!(response.text(), EXPECTED);
    assert_eq!(
        response.header("content-security-policy"),
        Some("script-src 'nonce-/+8='; style-src 'nonce-/+8='")
    );
}

#[cfg(feature = "oxblade")]
#[tokio::test]
async fn blade_provider_renders_nonce_in_middleware() {
    use oxblade_laravel::{BladeEngine, BladeServiceProvider};

    let dir = tempfile::tempdir().unwrap();
    let builder = Application::configure()
        .for_testing(dir.path())
        .with_providers(|providers| {
            providers.add(SecureHeadersServiceProvider);
            providers.add(BladeServiceProvider::new(|_| BladeEngine::new()));
        });
    assert_provider_view(&dir, builder, "blade.html").await;
}

#[cfg(feature = "minijinja")]
#[tokio::test]
async fn minijinja_provider_renders_nonce_in_middleware() {
    let dir = tempfile::tempdir().unwrap();
    let builder = Application::configure()
        .for_testing(dir.path())
        .with_providers(|providers| {
            providers.add(SecureHeadersServiceProvider);
        });
    assert_provider_view(&dir, builder, "html").await;
}

#[cfg(feature = "oxblade")]
#[tokio::test]
async fn blade_helper_checks_target_arity_type_and_scope() {
    use oxblade::{engine::Environment, loader::MemoryLoader};

    let env = laravel_rust_secure_headers::blade::register(Environment::builder(MemoryLoader::new())).build();
    let render = |source| {
        env.render_str(source, Default::default())
            .map(|html| html.to_string())
    };
    assert!(
        render(TEMPLATE)
            .unwrap_err()
            .to_string()
            .contains("requires SecureHeadersMiddleware")
    );
    scope_nonces(fixed_store(), async {
        assert_eq!(render(TEMPLATE).unwrap(), EXPECTED);
        assert!(
            render("{{ csp_nonce('img') }}")
                .unwrap_err()
                .to_string()
                .contains("invalid CSP nonce target")
        );
        assert!(
            render("{{ csp_nonce('script', 'style') }}")
                .unwrap_err()
                .to_string()
                .contains("zero or one")
        );
        assert!(
            render("{{ csp_nonce(4) }}")
                .unwrap_err()
                .to_string()
                .contains("expects a string")
        );
    })
    .await;
    assert!(render(TEMPLATE).is_err());
}

#[cfg(feature = "minijinja")]
#[tokio::test]
async fn minijinja_helper_checks_target_arity_type_and_scope() {
    use laravel::view::minijinja::{AutoEscape, Environment};

    let mut env = Environment::new();
    env.set_auto_escape_callback(|_| AutoEscape::Html);
    laravel_rust_secure_headers::minijinja::register(&mut env);
    let render = |source| env.render_str(source, ());
    assert!(
        render(TEMPLATE)
            .unwrap_err()
            .to_string()
            .contains("requires SecureHeadersMiddleware")
    );
    scope_nonces(fixed_store(), async {
        assert_eq!(render(TEMPLATE).unwrap(), EXPECTED);
        assert!(
            render("{{ csp_nonce('img') }}")
                .unwrap_err()
                .to_string()
                .contains("invalid CSP nonce target")
        );
        assert!(render("{{ csp_nonce('script', 'style') }}").is_err());
        assert!(render("{{ csp_nonce(4) }}").is_err());
    })
    .await;
    assert!(render(TEMPLATE).is_err());
}

fn fixed_store() -> Arc<NonceStore> {
    Arc::new(NonceStore::new(FixedNonceGenerator::new(NONCE)))
}
