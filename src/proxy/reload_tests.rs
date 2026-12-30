use super::*;
use crate::config::Config;
use crate::secret_session::SecretSession;
use std::sync::Mutex;

const BASE: &str = r#"
[providers.plain]
type = "plain"

[secrets]
API_TOKEN = { provider = "plain", value = "old-token" }
OTHER = { provider = "plain", value = "other-token" }

[proxy]
audit = false

[[proxy.rules]]
secret = "API_TOKEN"
domain = "api.example.com"
paths = ["/v1/**"]
"#;

fn parse(toml: &str) -> Config {
    toml_edit::de::from_str(toml).unwrap()
}

/// Hands out each config once, as if it had just been edited
#[derive(Default)]
struct Edits(
    Mutex<Option<(String, Vec<&'static str>)>>,
    std::sync::atomic::AtomicBool,
);

impl Edits {
    fn save(&self, toml: String, changed: &[&'static str]) {
        *self.0.lock().unwrap() = Some((toml, changed.to_vec()));
    }
}

impl ReloadSource for Edits {
    fn reload(&self, apply: &mut dyn FnMut(Reloaded) -> Result<()>) -> Result<bool> {
        let Some((toml, changed)) = self.0.lock().unwrap().take() else {
            return Ok(false);
        };
        let config = parse(&toml);
        let applied = apply(Reloaded {
            leases: config.leases.clone(),
            changed: changed.into_iter().map(String::from).collect(),
            config: Arc::new(config),
        });
        self.1
            .store(applied.is_err(), std::sync::atomic::Ordering::Release);
        applied.map(|()| true)
    }

    fn is_rejected(&self) -> bool {
        self.1.load(std::sync::atomic::Ordering::Acquire)
    }
}

fn start() -> (ProxyPlan, Arc<Edits>) {
    let (plan, edits, _) = start_with_session();
    (plan, edits)
}

fn start_with_session() -> (ProxyPlan, Arc<Edits>, Arc<SecretSession>) {
    let config = parse(BASE);
    let values = [("API_TOKEN".to_string(), "old-token".to_string())].into();
    let plan = ProxyPlan::new(config.proxy.as_ref().unwrap(), &values).unwrap();
    let profile = vec!["default".to_string()];
    let context = crate::daemon::ResolveContext {
        config: "fnox.toml".into(),
        profile: profile.clone(),
        age_key_file: None,
        if_missing: None,
        no_defaults: false,
        non_interactive: true,
        no_daemon: true,
    };
    let session = Arc::new(SecretSession::new(
        config.clone(),
        profile,
        context,
        crate::daemon::Purpose::Proxy,
        IndexMap::new(),
    ));
    plan.set_session(session.clone());
    let edits = Arc::new(Edits::default());
    plan.set_reload(edits.clone(), Arc::new(config));
    (plan, edits, session)
}

/// Decide on a request as the server does. Returns the header sent upstream.
async fn send(plan: &ProxyPlan, domain: &str, path: &str, placeholder: &str) -> Result<String> {
    let policy = plan.policy.reloaded().await.unwrap();
    let mut url = reqwest::Url::parse(&format!("https://{domain}{path}")).unwrap();
    let mut headers = vec![("authorization".to_string(), placeholder.to_string())];
    policy.refresh_pending(domain, "GET", &url, &headers).await;
    policy
        .while_current(|| policy.authorize(domain, "GET", &mut url, &mut headers))
        .expect("nothing replaces the policy meanwhile")?;
    Ok(headers.remove(0).1)
}

#[tokio::test]
async fn a_rotated_secret_is_injected_behind_the_same_placeholder() {
    let (plan, edits) = start();
    let placeholder = plan.child_env["API_TOKEN"].clone();
    let get = async || send(&plan, "api.example.com", "/v1/x", &placeholder).await;
    assert_eq!(get().await.unwrap(), "old-token");

    edits.save(BASE.replace("old-token", "new-token"), &["API_TOKEN"]);
    assert_eq!(get().await.unwrap(), "new-token");

    // A response to an earlier request may still hold the old value
    let mut body = b"old-token new-token".to_vec();
    redact_values(&mut body, &plan.policy.redactions());
    assert_eq!(body, format!("{placeholder} {placeholder}").into_bytes());
}

#[tokio::test]
async fn an_unchanged_secret_keeps_its_value_without_being_resolved() {
    let (plan, edits) = start();
    let placeholder = plan.child_env["API_TOKEN"].clone();
    // Resolving it again would give the other value
    edits.save(BASE.replace("old-token", "not-resolved"), &[]);
    let sent = send(&plan, "api.example.com", "/v1/x", &placeholder).await;
    assert_eq!(sent.unwrap(), "old-token");
}

#[tokio::test]
async fn a_narrowed_or_removed_rule_stops_applying() {
    let (plan, edits) = start();
    let placeholder = plan.child_env["API_TOKEN"].clone();
    let get = async || send(&plan, "api.example.com", "/v1/x", &placeholder).await;

    edits.save(BASE.replace("/v1/**", "/v2/**"), &[]);
    assert!(get().await.is_err());
    edits.save(BASE.to_string(), &[]);
    assert_eq!(get().await.unwrap(), "old-token");

    // Without any rule, or without the table
    let rule = BASE.find("[[proxy.rules]]").unwrap();
    edits.save(BASE[..rule].to_string(), &[]);
    assert!(get().await.is_err());
    let mut body = b"old-token".to_vec();
    redact_values(&mut body, &plan.policy.redactions());
    assert_eq!(body, placeholder.clone().into_bytes());
    let table = BASE.find("[proxy]").unwrap();
    edits.save(BASE[..table].to_string(), &[]);
    assert!(get().await.is_err());

    // Added back, it works with the placeholder the command already has
    edits.save(BASE.to_string(), &[]);
    assert_eq!(get().await.unwrap(), "old-token");
}

#[tokio::test]
async fn an_unusable_config_leaves_the_rules_in_effect() {
    let (plan, edits) = start();
    let placeholder = plan.child_env["API_TOKEN"].clone();
    edits.save(BASE.replace("/v1/**", "no-slash"), &["API_TOKEN"]);
    let sent = send(&plan, "api.example.com", "/v1/x", &placeholder).await;
    assert_eq!(sent.unwrap(), "old-token");
}

#[tokio::test]
async fn a_new_rule_works_and_says_its_placeholder_is_not_in_the_environment() {
    let (plan, edits) = start();
    let handle = plan.handle();
    assert!(handle.rules_for("API_TOKEN")[0].in_child_env);
    assert!(handle.rules_for("OTHER").is_empty());

    edits.save(
        format!("{BASE}\n[[proxy.rules]]\nsecret = \"OTHER\"\ndomain = \"other.example.com\"\n"),
        &["OTHER"],
    );
    handle.reload().await;
    let added = handle.rules_for("OTHER").remove(0);
    assert!(!added.in_child_env);
    assert!(handle.rules_for("API_TOKEN")[0].in_child_env);
    let sent = send(&plan, "other.example.com", "/", &added.placeholder).await;
    assert_eq!(sent.unwrap(), "other-token");
    // Each secret still goes only where its own rule says
    let sent = send(&plan, "api.example.com", "/v1/x", &added.placeholder).await;
    assert!(sent.is_err() || sent.unwrap() == added.placeholder);
}

#[tokio::test]
async fn a_request_that_waited_through_a_reload_is_not_decided_by_the_old_rules() {
    let (plan, edits) = start();
    let old = plan.policy.reloaded().await.unwrap();
    assert!(old.while_current(|| ()).is_some());
    edits.save(BASE.replace("old-token", "new-token"), &["API_TOKEN"]);
    plan.handle().reload().await;
    assert!(old.while_current(|| ()).is_none());
}

#[tokio::test]
async fn a_value_read_from_an_earlier_config_is_not_used() {
    let (plan, edits) = start();
    edits.save(BASE.replace("old-token", "new-token"), &["API_TOKEN"]);
    plan.handle().reload().await;
    let values = &plan.policy.values;
    // As a lookup that started before the reload would
    assert!(!values.fill("API_TOKEN", "old-token".into(), 0).unwrap());
    assert!(values.fill("API_TOKEN", "new-token".into(), 1).unwrap());
}

#[tokio::test]
async fn request_secret_does_not_hand_back_a_value_from_an_earlier_config() {
    let (plan, edits, session) = start_with_session();
    let placeholder = plan.child_env["API_TOKEN"].clone();
    let secret = parse(BASE).secrets["API_TOKEN"].clone();
    let server = crate::mcp::FnoxMcpServer::new(session.clone(), Default::default());

    // Rotated while no rule names it, so adding the rule back changes nothing
    let rule = BASE.find("[[proxy.rules]]").unwrap();
    let rotated = BASE.replace("old-token", "new-token");
    edits.save(rotated[..rule].to_string(), &[]);
    plan.handle().reload().await;
    edits.save(rotated, &[]);
    // As a lookup that started before the rotation could leave it
    session.add("API_TOKEN", secret, "old-token".into()).await;

    let said = server.hand_to_proxy(&plan.handle(), "API_TOKEN").await;
    assert!(said.contains(&placeholder), "{said}");
    let sent = send(&plan, "api.example.com", "/v1/x", &placeholder).await;
    assert_eq!(sent.unwrap(), "new-token");
}

#[tokio::test]
async fn request_secret_says_when_a_stored_value_is_not_in_use() {
    let (plan, edits, session) = start_with_session();
    let secret = parse(BASE).secrets["API_TOKEN"].clone();
    let server = crate::mcp::FnoxMcpServer::new(session.clone(), Default::default());
    let hand = async || server.hand_to_proxy(&plan.handle(), "API_TOKEN").await;
    assert!(!hand().await.contains("isn't used yet"));

    let stored = BASE.replace("old-token", "new-token");
    edits.save(stored.replace("/v1/**", "no-slash"), &["API_TOKEN"]);
    // As request_secret does when it reads the stored value back
    session
        .add("API_TOKEN", secret.clone(), "new-token".into())
        .await;
    let said = hand().await;
    assert!(said.contains("isn't used yet"), "{said}");

    // The config still has the error, but the proxy has the value
    session.add("API_TOKEN", secret, "old-token".into()).await;
    let said = hand().await;
    assert!(!said.contains("isn't used yet"), "{said}");

    edits.save(stored, &["API_TOKEN"]);
    assert!(!hand().await.contains("isn't used yet"));
    let placeholder = plan.child_env["API_TOKEN"].clone();
    let sent = send(&plan, "api.example.com", "/v1/x", &placeholder).await;
    assert_eq!(sent.unwrap(), "new-token");
}

#[tokio::test]
async fn a_value_handed_over_after_another_reload_is_refused() {
    let (plan, edits) = start();
    let handle = plan.handle();
    let (_, reloads) = handle.accepted_config();
    edits.save(BASE.replace("old-token", "new-token"), &["API_TOKEN"]);
    handle.reload().await;
    assert!(
        !handle
            .set_value("API_TOKEN", "old-token".into(), reloads)
            .unwrap()
    );
    let (_, reloads) = handle.accepted_config();
    assert!(
        handle
            .set_value("API_TOKEN", "newer".into(), reloads)
            .unwrap()
    );
}

#[tokio::test]
async fn a_new_lease_needs_a_restart() {
    let (plan, edits) = start();
    let placeholder = plan.child_env["API_TOKEN"].clone();
    edits.save(
        format!(
            "{}\n[[proxy.rules]]\nlease = \"forge\"\ndomain = \"forge.example.com\"\n\
             [leases.forge]\ntype = \"gitlab\"\nproject = \"team/app\"\n",
            BASE.replace("/v1/**", "/v2/**")
        ),
        &[],
    );
    let sent = send(&plan, "api.example.com", "/v1/x", &placeholder).await;
    assert_eq!(sent.unwrap(), "old-token", "nothing of it is used");
}

#[tokio::test]
async fn the_mcp_allowlist_follows_the_config() {
    let (plan, edits) = start();
    let handle = plan.handle();
    let starting = Some(vec!["API_TOKEN".to_string()]);
    assert_eq!(handle.mcp_secrets(&starting), starting);
    edits.save(format!("{BASE}\n[mcp]\nsecrets = [\"OTHER\"]\n"), &[]);
    handle.reload().await;
    assert_eq!(
        handle.mcp_secrets(&starting),
        Some(vec!["OTHER".to_string()])
    );
}
