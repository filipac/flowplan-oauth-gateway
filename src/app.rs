use laravel::Application;
use laravel::foundation::ApplicationBuilder;

use crate::config::Gateway;
use crate::routes;

laravel::db::migrations!(fn migrations = "database/migrations");

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_migrations(migrations())
        .with_schema(laravel::db::schema!("database/schema"))
        .with_views(|views, _| {
            views.namespace("gateway", laravel::embed!("resources/views"));
        })
        .with_routing(|routing, _| {
            routing.routes(routes::gateway::routes).health("/up");
        })
        .with_middleware(|middleware, config| {
            let proxies = &config.section::<Gateway>().trusted_proxies;
            if !proxies.is_empty() {
                middleware
                    .try_trust_proxies(proxies)
                    .expect("TRUSTED_PROXIES lists IP addresses, networks or *");
            }
        })
}

pub fn create() -> Application {
    configure().create()
}
