use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("oauth_clients", |table| {
            table.string("id").primary();
            table.string("name");
            table.text("redirect_uris");
            table.string("auth_method").length(32);
            table.string("secret_hash").length(64).nullable();
            table.timestamp("created_at");
            table.timestamp("last_used_at").nullable();
        })
        .await?;

    // A pending authorization between the consent page and the user's decision.
    tx.schema()
        .create("oauth_requests", |table| {
            table.string("id").primary();
            table.string("client_id").index();
            table.text("redirect_uri");
            table.text("state").nullable();
            table.string("code_challenge").length(64);
            table.string("resource");
            table.timestamp("expires_at").index();
        })
        .await?;

    // One connection of a client to FlowPlan; holds the FlowPlan token, encrypted with APP_KEY.
    tx.schema()
        .create("oauth_grants", |table| {
            table.string("id").primary();
            table.string("client_id").index();
            table.text("flowplan_token");
            table.string("resource");
            table.timestamp("created_at");
            table.timestamp("last_used_at").nullable();
            table.timestamp("revoked_at").nullable();
        })
        .await?;

    tx.schema()
        .create("oauth_codes", |table| {
            table.string("code_hash").length(64).primary();
            table.string("grant_id").index();
            table.string("client_id");
            table.text("redirect_uri");
            table.string("code_challenge").length(64);
            table.timestamp("expires_at").index();
            table.timestamp("used_at").nullable();
        })
        .await?;

    tx.schema()
        .create("oauth_tokens", |table| {
            table.string("id").primary();
            table.string("grant_id").index();
            table.string("access_hash").length(64).unique();
            table.timestamp("access_expires_at");
            table.string("refresh_hash").length(64).unique();
            table.timestamp("refresh_expires_at").index();
            table.timestamp("rotated_at").nullable();
            table.timestamp("created_at");
        })
        .await
}
