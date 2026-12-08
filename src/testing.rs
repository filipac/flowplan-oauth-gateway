use laravel::Application;
use laravel::foundation::ApplicationBuilder;

/// Create a fresh application for tests, reading `.env.testing` or `.env` with the overrides below.
pub fn create() -> Application {
    configure().create()
}

pub fn configure() -> ApplicationBuilder {
    crate::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "true"),
            ("APP_URL", "https://gateway.test"),
            // A fixed, publicly known key used only by the test suite.
            ("APP_KEY", "base64:MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="),
            ("CACHE_STORE", "memory"),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            // Nothing listens here; tests that reach FlowPlan point this at a fake server.
            ("FLOWPLAN_MCP_URL", "http://127.0.0.1:9/api/mcp"),
            ("OTEL_SDK_DISABLED", "true"),
            ("QUEUE_CONNECTION", "sync"),
        ])
        .refresh_database()
}
