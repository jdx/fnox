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
        // What the caller just read or stored, from the config on disk
        let newest = self.session.cached(name).await.flatten();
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
            let is_newest = newest.as_ref().is_none_or(|newest| *newest == value);
            match proxy.set_value(name, value, reloads) {
                // A provider can hold the value outside the config, so the proxy
                // may have the newest one even if the config has an error
                Ok(true) if is_newest => return proxy_usage(proxy, name),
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

/// A value stored in a config the proxy can't use isn't the one it injects
fn rejected_note(proxy: &ProxyHandle) -> &'static str {
    if proxy.config_rejected() {
        " But the config has an error, so the proxy still uses the last one that worked: a value just stored in the config isn't used yet. Ask the user to fix the error in fnox's output; the proxy then uses the new value by itself."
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
