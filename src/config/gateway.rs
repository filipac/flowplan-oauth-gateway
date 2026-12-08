use laravel::config::Section;

#[derive(Debug, Clone, Section)]
pub struct Gateway {
    /// FlowPlan's MCP endpoint that requests are forwarded to.
    #[env("FLOWPLAN_MCP_URL", required)]
    pub flowplan_mcp_url: String,

    /// Host header for FlowPlan when `flowplan_mcp_url` is an internal address.
    #[env("FLOWPLAN_HOST")]
    pub flowplan_host: Option<String>,

    #[env("OAUTH_REDIRECT_HOSTS", default = "chatgpt.com,claude.ai,claude.com")]
    pub redirect_hosts: String,

    #[env("TRUSTED_PROXIES", separator = ",")]
    pub trusted_proxies: Vec<String>,

    /// A text file whose contents go in front of FlowPlan's MCP server instructions.
    #[env("MCP_INSTRUCTIONS_FILE")]
    pub instructions_file: Option<String>,
}

impl Gateway {
    pub fn redirect_hosts(&self) -> Vec<String> {
        self.redirect_hosts
            .split(',')
            .map(|host| host.trim().to_ascii_lowercase())
            .filter(|host| !host.is_empty())
            .collect()
    }
}
