//! How the tools behave inside `fnox proxy run`, where the agent works with
//! placeholders and the proxy holds the real values.

use rmcp::ErrorData as McpError;
use rmcp::model::*;

use super::server::FnoxMcpServer;
use crate::proxy::ProxyHandle;

impl FnoxMcpServer {
    /// `get_secret` inside the proxy: the placeholder and where it works,
    /// never the value
    pub(super) async fn placeholder_result(
        &self,
        proxy: &ProxyHandle,
        name: &str,
    ) -> Result<CallToolResult, McpError> {
        proxy.reload().await;
        if let Some(allowlist) = proxy.mcp_secrets(&self.mcp_config.secrets)
            && !allowlist.iter().any(|allowed| allowed == name)
        {
            return Err(McpError::invalid_params(
                format!("Secret '{name}' not found in configuration"),
                None,
            ));
        }
        if proxy.is_dormant(name) {
            return Err(McpError::invalid_request(
                format!(
                    "The optional proxy rule for '{name}' is dormant. Ask the user to declare '{name}' in the active profile and reload or restart the proxy."
                ),
                None,
            ));
        }
        if proxy.rules_for(name).is_empty() {
            return Err(McpError::invalid_request(
                format!(
                    "No proxy rule uses '{name}', so it isn't available inside fnox proxy run. Ask the user to add a [[proxy.rules]] entry for it."
                ),
                None,
            ));
        }
        let mut text = proxy_usage(proxy, name);
        if proxy.is_pending(name) {
            text.push_str(
                " It isn't set yet, so those requests are refused until it is; call request_secret to ask the user for it.",
            );
        }
        Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
    }

    /// Give the proxy the value `name` has now, and say how the agent can use
    /// it
    pub(crate) async fn hand_to_proxy(&self, proxy: &ProxyHandle, name: &str) -> String {
        const ATTEMPTS: usize = 3;
        for _ in 0..ATTEMPTS {
            // Storing the value may have changed the config
            proxy.reload().await;
            if proxy.rules_for(name).is_empty() {
                return format!(
                    "No proxy rule uses '{name}', so nothing in this session can use it until a [[proxy.rules]] entry names it."
                );
            }
            let (accepted, reloads) = proxy.accepted_config();
            let value = match accepted {
                // The session may have cached a value from an earlier config,
                // which would undo a rotation
                Some(config) => match self.session.load_value_without_daemon(&config, name).await {
                    Ok(value) => value,
                    Err(error) => {
                        return format!(
                            "fnox couldn't read '{name}' back, so the proxy doesn't have it yet: {error}"
                        );
                    }
                },
                None => self.session.cached(name).await.flatten(),
            };
            let Some(value) = value else {
                return format!(
                    "fnox couldn't read '{name}' back, so the proxy doesn't have it yet.{}",
                    rejected_note(proxy)
                );
            };
            match proxy.set_value(name, value, reloads) {
                Ok(true) => return proxy_usage(proxy, name) + rejected_note(proxy),
                // The config changed while the value was read
                Ok(false) => {}
                Err(error) => return format!("The proxy refused the value: {error}"),
            }
        }
        format!(
            "The config kept changing while fnox read '{name}', so the proxy may not have the new value yet; call request_secret again."
        )
    }
}

/// What to add while the config on disk can't be used. The value may still be
/// the newest one, if a provider holds it outside the config, so this doesn't
/// say that it isn't.
fn rejected_note(proxy: &ProxyHandle) -> &'static str {
    if proxy.config_rejected() {
        " The config has an error, so the proxy uses the last one that worked. If a newer value is only in the config with the error, the proxy uses it once the user fixes that; fnox's output says what is wrong."
    } else {
        ""
    }
}

/// "Send its placeholder …; the proxy injects the real value into requests to …"
pub(super) fn proxy_usage(proxy: &ProxyHandle, name: &str) -> String {
    let rules = proxy.rules_for(name);
    let Some(first) = rules.first() else {
        return String::new();
    };
    let mut domains: Vec<&str> = Vec::new();
    for rule in &rules {
        if !domains.contains(&rule.domain.as_str()) {
            domains.push(&rule.domain);
        }
    }
    let place = if first.in_child_env {
        format!("in ${}", first.env)
    } else {
        format!(
            "added after this session started, so not in your environment: set ${} to it for a command that reads that variable",
            first.env
        )
    };
    format!(
        "Its placeholder is {} ({place}): send that where the secret goes, and the proxy replaces it with the real value in requests to {}.",
        first.placeholder,
        domains.join(", ")
    )
}
