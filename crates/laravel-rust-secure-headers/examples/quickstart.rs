//! Configure the provider and apply security headers to a Laravel route.

use laravel::Application;
use laravel_rust_secure_headers::{
    SecureHeaders, SecureHeadersConfig, SecureHeadersError, SecureHeadersMiddleware, SecureHeadersSection,
    SecureHeadersServiceProvider,
};

fn main() -> Result<(), SecureHeadersError> {
    let mut headers = SecureHeadersConfig::default();
    headers.hsts.enable = true;

    println!(
        "{}",
        SecureHeaders::new(headers.clone()).headers()?["Strict-Transport-Security"]
    );

    let _app = Application::configure()
        .with_providers(|providers| {
            providers.add(SecureHeadersServiceProvider);
        })
        .with_config(move |config, _| {
            if let Some(section) = config.get_mut::<SecureHeadersSection>() {
                section.headers = headers;
            }
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .get("/", || async { "Hello!" })
                    .middleware(SecureHeadersMiddleware::new());
            });
        });

    Ok(())
}
