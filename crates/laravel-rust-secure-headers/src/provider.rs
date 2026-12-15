use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::{SecureHeaders, SecureHeadersSection};

/// Registers configuration and the serializer like PHP's `SecureHeadersServiceProvider`.
///
/// Add [`crate::SecureHeadersMiddleware`] to the routes that should receive headers.
///
/// ```
/// use laravel::Application;
/// use laravel_rust_secure_headers::SecureHeadersServiceProvider;
/// let _builder = Application::configure().with_providers(|providers| {
///     providers.add(SecureHeadersServiceProvider);
/// });
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct SecureHeadersServiceProvider;

#[derive(Clone, Copy)]
pub(crate) struct ProviderRegistered;

impl ServiceProvider for SecureHeadersServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
        config.set(ProviderRegistered);

        #[cfg(feature = "oxblade")]
        oxblade_laravel::try_register_blade_extensions(config, |builder, _| {
            Ok(crate::blade::register(builder))
        });
    }

    fn register(&self, app: &mut Registrar) {
        // Laravel wraps singleton values in Arc when resolving them.
        app.singleton(|app: Container| async move {
            let section = app.config().get::<SecureHeadersSection>();
            Ok(section.cloned().unwrap_or_default().serializer()?)
        });

        #[cfg(feature = "minijinja")]
        app.views().minijinja(crate::minijinja::register);
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        // The singleton factory loads and validates the configuration before publishing it.
        app.resolve::<SecureHeaders>().await?;
        Ok(())
    }
}
