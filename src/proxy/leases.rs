//! Leases that rules name instead of secrets. The proxy mints a lease the
//! first time a request carries one of its placeholders, shares it across
//! requests while it is valid, mints a new one shortly before it expires,
//! and revokes every lease it minted when the session ends.
//!
//! Minted leases are recorded in the project's lease ledger, so `fnox lease
//! list` and `fnox lease revoke` see them. The ledger keeps their credentials,
//! encrypted, only for revoking them: `fnox exec` never reuses a credential
//! meant only for the proxy. The proxy never reuses a lease another command
//! cached either: that value has been in a child's environment.

use super::*;
use crate::lease::{self, LeaseLedger, LeaseRecord};
use crate::lease_backends::{Lease, LeaseBackend, LeaseBackendConfig};
use crate::providers::Provider;
use chrono::{DateTime, Utc};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long minting or revoking one lease may take, unless a `command`
/// lease's own timeout is longer
const LEASE_TIMEOUT: Duration = Duration::from_secs(30);

/// How long encrypting a minted lease's credentials may hold up a request,
/// and how long shutdown waits for the ledger
const LEDGER_TIMEOUT: Duration = Duration::from_secs(5);

/// How long after a failed mint a request may try again
const MINT_RETRY: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });

/// Renew a lease when this much of it is left, or a quarter of its lifetime
/// if that is shorter
const RENEW_BEFORE: Duration = Duration::from_secs(lease::LEASE_REUSE_BUFFER_SECS as u64);

/// How long after its expiry a lease is forgotten, if its backend has nothing
/// to revoke by then. Leaves room for a clock that is ahead of the service's,
/// and for responses that are still arriving.
const FORGET_AFTER: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 15 * 60 });

/// The variable a lease rule injects: its `credential`, or the only variable
/// its lease produces
pub fn lease_credential(
    rule: &ProxyRule,
    name: &str,
    config: &LeaseBackendConfig,
) -> Result<String> {
    if matches!(config, LeaseBackendConfig::AwsSts { .. }) {
        return Err(proxy_error(format!(
            "lease '{name}' is an aws-sts lease, whose credentials sign requests; a rule can only substitute a header, a query parameter, or a JSON field"
        )));
    }
    let produced = config.produced_env_vars();
    match &rule.credential {
        // A lease whose variables aren't known until it runs (a `command`
        // lease) is checked when it is minted
        Some(credential) if produced.is_empty() || produced.contains(&credential.as_str()) => {
            Ok(credential.clone())
        }
        Some(credential) => Err(proxy_error(format!(
            "lease '{name}' doesn't produce '{credential}'; it produces {}",
            produced.join(", ")
        ))),
        None => match produced.as_slice() {
            [only] => Ok(only.to_string()),
            [] => Err(proxy_error(format!(
                "rule for lease '{name}' needs `credential`, the variable to inject, because the lease's variables aren't known until it runs"
            ))),
            several => Err(proxy_error(format!(
                "lease '{name}' produces several variables ({}); set `credential` on the rule to pick one",
                several.join(", ")
            ))),
        },
    }
}

/// What the proxy needs to record the leases it mints and keep their
/// parent credentials out of its messages
#[derive(Default)]
pub struct LeaseSetup {
    /// The project directory whose lease ledger records minted leases
    pub ledger: Option<PathBuf>,
    /// The encryption provider, by name, that encrypts the credentials the
    /// ledger keeps to revoke a lease later. Without one none are kept.
    pub encryption: Option<(String, Arc<dyn Provider>)>,
    /// Values, such as the leases' parent credentials, removed from errors
    /// before they are logged
    pub hidden: Vec<String>,
}

/// The leases a proxy's rules name
#[derive(Default)]
pub(super) struct ProxyLeases {
    slots: HashMap<String, LeaseSlot>,
    setup: LeaseSetup,
    /// Writes the ledger, when there is one
    writer: Option<LedgerWriter>,
    /// Set when the session ends: nothing is minted after that
    closed: AtomicBool,
}

impl std::fmt::Debug for ProxyLeases {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyLeases")
            .field("leases", &self.slots.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

struct LeaseSlot {
    backend: Arc<dyn LeaseBackend>,
    duration: Duration,
    /// How long minting or revoking one lease may take
    timeout: Duration,
    config_hash: String,
    /// The variables rules inject
    credentials: Vec<String>,
    /// Held while a lease is minted, so concurrent requests share one
    state: tokio::sync::Mutex<SlotState>,
    /// Why the last mint failed, for the requests it refuses
    failure: std::sync::Mutex<Option<String>>,
}

#[derive(Default)]
struct SlotState {
    /// When the lease in use expires, if it does
    expires_at: Option<DateTime<Utc>>,
    /// When to mint the next one; `None` while no lease is in use
    renew_at: Option<RenewAt>,
    last_failure: Option<Instant>,
    /// The leases minted this session, to revoke when it ends, without those
    /// that [`LeaseSlot::forget_expired`] dropped
    minted: Vec<Minted>,
}

struct Minted {
    lease: Lease,
    /// Its ledger record's `created_at`, which tells it apart from another
    /// record with the same lease ID
    recorded_at: DateTime<Utc>,
    /// Whether its record is in the ledger, or needn't be
    recorded: Arc<AtomicBool>,
}

#[derive(Clone, Copy)]
enum RenewAt {
    Never,
    At(DateTime<Utc>),
}

impl ProxyLeases {
    /// Prepare the leases `leases` names. `credentials` lists the variables
    /// rules inject from each.
    pub(super) fn new(
        leases: &IndexMap<String, LeaseBackendConfig>,
        credentials: &IndexMap<String, Vec<String>>,
        setup: LeaseSetup,
    ) -> Result<Self> {
        let mut slots = HashMap::new();
        for (name, credentials) in credentials {
            let config = leases
                .get(name)
                .ok_or_else(|| proxy_error(format!("rule references unknown lease '{name}'")))?;
            let backend: Arc<dyn LeaseBackend> = config.create_backend()?.into();
            let duration_str = config.duration().unwrap_or(lease::DEFAULT_LEASE_DURATION);
            let duration = lease::parse_duration(duration_str)?;
            if duration > backend.max_lease_duration() {
                return Err(proxy_error(format!(
                    "lease duration '{duration_str}' for '{name}' exceeds maximum {:?}",
                    backend.max_lease_duration()
                )));
            }
            // A `command` lease's own timeout reports a slow command better,
            // so leave it room to fire first
            let timeout = match config {
                LeaseBackendConfig::Command { timeout, .. } => {
                    LEASE_TIMEOUT.max(lease::parse_duration(timeout)? + Duration::from_secs(5))
                }
                _ => LEASE_TIMEOUT,
            };
            slots.insert(
                name.clone(),
                LeaseSlot {
                    backend,
                    duration,
                    timeout,
                    config_hash: config.config_hash(),
                    credentials: credentials.clone(),
                    state: tokio::sync::Mutex::new(SlotState::default()),
                    failure: std::sync::Mutex::new(None),
                },
            );
        }
        let writer = match &setup.ledger {
            Some(project_dir) if !slots.is_empty() => {
                Some(LedgerWriter::start(project_dir.clone())?)
            }
            _ => None,
        };
        Ok(Self {
            slots,
            setup,
            writer,
            closed: AtomicBool::new(false),
        })
    }

    /// Check that these leases can serve the rules of a reloaded config:
    /// their backends and parent credentials were set up when the proxy
    /// started. `credentials` lists the variables rules inject from each.
    pub(super) fn check_reload(
        &self,
        leases: &IndexMap<String, LeaseBackendConfig>,
        credentials: &IndexMap<String, Vec<String>>,
    ) -> Result<()> {
        for (name, credentials) in credentials {
            let same = self.slots.get(name).is_some_and(|slot| {
                leases
                    .get(name)
                    .is_some_and(|config| config.config_hash() == slot.config_hash)
                    && credentials
                        .iter()
                        .all(|credential| slot.credentials.contains(credential))
            });
            if !same {
                return Err(proxy_error(format!(
                    "lease '{name}' or its credential is new or changed, which needs a restart"
                )));
            }
        }
        Ok(())
    }

    /// Mint `name`'s leases with `backend` instead
    #[cfg(test)]
    pub(super) fn set_backend(&mut self, name: &str, backend: Arc<dyn LeaseBackend>) {
        self.slots
            .get_mut(name)
            .expect("the plan has this lease")
            .backend = backend;
    }

    /// Mint the leases among `names` that have no usable credential, or that
    /// are due for renewal
    pub(super) async fn ensure(&self, names: &[&str], values: &SecretValues) {
        let mut seen = HashSet::new();
        for name in names {
            if !seen.insert(*name) {
                continue;
            }
            if let Some(slot) = self.slots.get(*name) {
                slot.ensure(
                    name,
                    values,
                    &self.closed,
                    &self.setup,
                    self.writer.as_ref(),
                )
                .await;
            }
        }
    }

    /// Why a request that needs `name` can't have its credential
    pub(super) fn unavailable(&self, name: &str) -> FnoxError {
        let failure = self.slots.get(name).and_then(|slot| {
            slot.failure
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        });
        // Nothing is minted once the session is ending, so a stored failure
        // would wrongly promise a retry
        if self.closed.load(Ordering::SeqCst) {
            proxy_error(format!(
                "lease '{name}' is not available because the session is ending"
            ))
        } else if let Some(reason) = failure {
            proxy_error(format!(
                "lease '{name}' could not be minted: {reason}; a later request tries again"
            ))
        } else {
            proxy_error(format!("lease '{name}' has no credential yet; retry"))
        }
    }

    /// Stop injecting and minting leases, and revoke every lease minted this
    /// session, for backends that support revocation. A lease the backend
    /// couldn't revoke stays active in the ledger, for `fnox lease revoke` or
    /// `fnox lease cleanup`.
    pub(super) async fn revoke_all(&self, values: &SecretValues) {
        self.closed.store(true, Ordering::SeqCst);
        let mut slots = Vec::new();
        for (name, slot) in &self.slots {
            // Waits for a mint in flight, so its lease is revoked too
            let mut state = slot.state.lock().await;
            for credential in &slot.credentials {
                values.forget(&source(name, credential));
            }
            slot.forget_expired(name, values, &mut state);
            slots.push((name, slot, state));
        }
        // All at once, so shutdown waits for the slowest backend rather than
        // for every lease in turn
        let attempts = slots.iter().flat_map(|(name, slot, state)| {
            state.minted.iter().map(move |minted| async move {
                let outcome = slot.revoke(name, minted, &self.setup).await;
                (*name, minted, outcome)
            })
        });
        let mut revoked: Vec<(String, String, DateTime<Utc>)> = Vec::new();
        let mut unrevoked = Vec::new();
        for (name, minted, outcome) in futures::future::join_all(attempts).await {
            match outcome {
                Some(record) => revoked.push(record),
                None => unrevoked.push((name, minted)),
            }
        }
        let Some(writer) = &self.writer else {
            return;
        };
        // One deadline for the ledger. Writes run in order, so once the
        // marking is done every earlier record is written too, including
        // those of leases that are still valid and must stay findable for
        // `fnox lease revoke`.
        let marking = !revoked.is_empty();
        let done = writer.mark_revoked(revoked);
        match tokio::time::timeout(LEDGER_TIMEOUT, done).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => {
                tracing::warn!("fnox proxy: could not mark revoked leases in the ledger: {error}")
            }
            Ok(Err(_)) | Err(_) => {
                if marking {
                    tracing::warn!(
                        "fnox proxy: revoked leases may show as active in the lease ledger, which stayed locked"
                    );
                }
            }
        }
        for (name, minted) in &unrevoked {
            if !minted.recorded.load(Ordering::SeqCst) {
                tracing::warn!(
                    "fnox proxy: lease '{}' of '{name}' may still be valid and is not in the lease ledger; revoke it in the service",
                    minted.lease.lease_id
                );
            }
        }
    }
}

/// Writes the lease ledger on a thread of its own, one change at a time and
/// in order. The ledger's lock blocks, and another fnox may hold it for a
/// while, such as `fnox lease revoke` waiting on a backend: requests don't
/// wait for it, and, unlike the blocking pool, a detached thread doesn't hold
/// up fnox's exit.
struct LedgerWriter {
    changes: std::sync::Mutex<std::sync::mpsc::Sender<LedgerChange>>,
}

enum LedgerChange {
    /// Add a record, and set the flag once it is saved
    Record(Box<LeaseRecord>, Arc<AtomicBool>),
    /// Mark records revoked, by backend, lease ID and creation time
    MarkRevoked(
        Vec<(String, String, DateTime<Utc>)>,
        tokio::sync::oneshot::Sender<Result<()>>,
    ),
}

impl LedgerWriter {
    fn start(project_dir: PathBuf) -> Result<Self> {
        let (changes, received) = std::sync::mpsc::channel::<LedgerChange>();
        std::thread::Builder::new()
            .name("fnox-lease-ledger".to_string())
            .spawn(move || {
                // Records not saved yet. Each change tries them again first,
                // so a failed write doesn't leave a valid lease out of the
                // ledger for good.
                let mut pending: Vec<(LeaseRecord, Arc<AtomicBool>)> = Vec::new();
                for change in received {
                    let (revoked, done) = match change {
                        LedgerChange::Record(record, saved) => {
                            pending.push((*record, saved));
                            (Vec::new(), None)
                        }
                        LedgerChange::MarkRevoked(revoked, done) => (revoked, Some(done)),
                    };
                    let written = if pending.is_empty() && revoked.is_empty() {
                        Ok(())
                    } else {
                        Self::apply(&project_dir, |ledger| {
                            for (record, _) in &pending {
                                ledger.add(record.clone());
                            }
                            mark_revoked(ledger, &revoked);
                        })
                    };
                    match &written {
                        Ok(()) => {
                            for (_, saved) in pending.drain(..) {
                                saved.store(true, Ordering::SeqCst);
                            }
                        }
                        Err(error) if done.is_none() => tracing::warn!(
                            "fnox proxy: {} lease(s) are not in the ledger yet, and are tried again with its next change: {error}",
                            pending.len()
                        ),
                        Err(_) => {}
                    }
                    if let Some(done) = done {
                        let _ = done.send(written);
                    }
                }
            })
            .map_err(|error| proxy_error(format!("could not start the lease ledger writer: {error}")))?;
        Ok(Self {
            changes: std::sync::Mutex::new(changes),
        })
    }

    fn apply(project_dir: &std::path::Path, change: impl FnOnce(&mut LeaseLedger)) -> Result<()> {
        let _lock = LeaseLedger::lock(project_dir)?;
        let mut ledger = LeaseLedger::load(project_dir)?;
        change(&mut ledger);
        ledger.save(project_dir)
    }

    fn send(&self, change: LedgerChange) {
        let _ = self
            .changes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(change);
    }

    /// Add `record`; returns the flag set once it is saved
    fn record(&self, record: LeaseRecord) -> Arc<AtomicBool> {
        let saved = Arc::new(AtomicBool::new(false));
        self.send(LedgerChange::Record(Box::new(record), saved.clone()));
        saved
    }

    /// Mark `revoked` revoked, after every change sent before
    fn mark_revoked(
        &self,
        revoked: Vec<(String, String, DateTime<Utc>)>,
    ) -> tokio::sync::oneshot::Receiver<Result<()>> {
        let (done, marked) = tokio::sync::oneshot::channel();
        self.send(LedgerChange::MarkRevoked(revoked, done));
        marked
    }
}

/// Mark the records `revoked` names revoked, by backend, lease ID and
/// creation time: lease IDs need not be unique, even within one backend
fn mark_revoked(ledger: &mut LeaseLedger, revoked: &[(String, String, DateTime<Utc>)]) {
    for (name, lease_id, recorded_at) in revoked {
        if let Some(index) = ledger.leases.iter().position(|record| {
            !record.revoked
                && record.backend_name == *name
                && record.lease_id == *lease_id
                && record.created_at == *recorded_at
        }) {
            ledger.mark_revoked_at(index);
        }
    }
}

/// Why minting a lease failed
enum MintError {
    /// The backend failed. Its error can quote a parent credential, such as a
    /// `command` lease's stderr, so it goes only to fnox's log, scrubbed.
    Backend(FnoxError),
    /// fnox can't use the lease it got, for this reason
    Unusable(String),
}

impl MintError {
    /// One of fnox's own checks refused the lease
    fn unusable(error: FnoxError) -> Self {
        Self::Unusable(match error {
            FnoxError::Config(message) => message.trim_start_matches("proxy: ").to_string(),
            other => other.to_string(),
        })
    }
}

impl LeaseSetup {
    /// `message` without the hidden values
    fn scrub(&self, message: &str) -> String {
        let mut message = message.to_string();
        for value in &self.hidden {
            if let Some(value) = crate::redact::redactable(value) {
                message = message.replace(value, crate::redact::MARKER);
            }
        }
        message
    }
}

fn source(name: &str, credential: &str) -> Source {
    Source::Lease {
        lease: name.to_string(),
        credential: credential.to_string(),
    }
}

impl LeaseSlot {
    /// Revoke `minted`. Returns its backend, lease ID and record time for
    /// the ledger when it is no longer valid.
    async fn revoke(
        &self,
        name: &str,
        minted: &Minted,
        setup: &LeaseSetup,
    ) -> Option<(String, String, DateTime<Utc>)> {
        let lease = &minted.lease;
        let revoke = self
            .backend
            .revoke_lease(&lease.lease_id, Some(&lease.credentials));
        match tokio::time::timeout(self.timeout, revoke).await {
            Ok(Ok(())) => tracing::debug!("fnox proxy: revoked lease '{}'", lease.lease_id),
            Ok(Err(error)) => {
                tracing::warn!(
                    "fnox proxy: could not revoke lease '{}' of '{name}': {}; run `fnox lease revoke {}` to retry, or revoke it in the service",
                    lease.lease_id,
                    setup.scrub(&error.to_string()),
                    lease.lease_id
                );
                return None;
            }
            Err(_) => {
                tracing::warn!(
                    "fnox proxy: revoking lease '{}' of '{name}' took longer than {}s; run `fnox lease revoke {}` to retry, or revoke it in the service",
                    lease.lease_id,
                    self.timeout.as_secs(),
                    lease.lease_id
                );
                return None;
            }
        }
        Some((name.to_string(), lease.lease_id.clone(), minted.recorded_at))
    }

    async fn ensure(
        &self,
        name: &str,
        values: &SecretValues,
        closed: &AtomicBool,
        setup: &LeaseSetup,
        writer: Option<&LedgerWriter>,
    ) {
        if closed.load(Ordering::SeqCst) {
            return;
        }
        let mut state = self.state.lock().await;
        // The session may have ended while this waited for another mint
        if closed.load(Ordering::SeqCst) {
            return;
        }
        let now = Utc::now();
        match state.renew_at {
            Some(RenewAt::Never) => return,
            Some(RenewAt::At(at)) if now < at => return,
            _ => {}
        }
        let due = state
            .last_failure
            .is_none_or(|at| at.elapsed() >= MINT_RETRY);
        if due {
            let failure = match self.mint(name, values, &mut state, setup, writer).await {
                Ok(()) => None,
                Err(MintError::Backend(error)) => {
                    tracing::warn!(
                        "fnox proxy: could not mint lease '{name}': {}",
                        setup.scrub(&error.to_string())
                    );
                    Some("the lease backend failed, and fnox's log has its error".to_string())
                }
                Err(MintError::Unusable(reason)) => {
                    tracing::warn!("fnox proxy: could not mint lease '{name}': {reason}");
                    Some(reason)
                }
            };
            state.last_failure = failure.is_some().then(Instant::now);
            *self.failure.lock().unwrap_or_else(|e| e.into_inner()) = failure;
        }
        // An expired credential is never injected, including one whose
        // renewal just failed
        if state.expires_at.is_some_and(|at| at <= Utc::now()) {
            for credential in &self.credentials {
                values.forget(&source(name, credential));
            }
            state.expires_at = None;
            state.renew_at = None;
        }
        // After the values above were replaced or dropped, so theirs go too
        self.forget_expired(name, values, &mut state);
    }

    /// Drop the leases that expired more than [`FORGET_AFTER`] ago, unless
    /// their backend may still have something to revoke. A session can last
    /// for weeks and mint a lease every hour, and each one makes redacting
    /// every response slower.
    fn forget_expired(&self, name: &str, values: &SecretValues, state: &mut SlotState) {
        if self.backend.revocable_after_expiry() {
            return;
        }
        let cutoff = Utc::now() - chrono::Duration::from_std(FORGET_AFTER).unwrap_or_default();
        let (expired, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut state.minted)
            .into_iter()
            .partition(|minted| minted.lease.expires_at.is_some_and(|at| at <= cutoff));
        state.minted = kept;
        if expired.is_empty() {
            return;
        }
        for credential in &self.credentials {
            let value = |minted: &Minted| minted.lease.credentials.get(credential).cloned();
            // A backend may return the same value for two leases
            let live: Vec<_> = state.minted.iter().filter_map(value).collect();
            let expired: Vec<_> = expired.iter().filter_map(value).collect();
            let expired: Vec<_> = expired.iter().filter(|v| !live.contains(v)).collect();
            values.drop_retired(&source(name, credential), &expired);
        }
    }

    async fn mint(
        &self,
        name: &str,
        values: &SecretValues,
        state: &mut SlotState,
        setup: &LeaseSetup,
        writer: Option<&LedgerWriter>,
    ) -> std::result::Result<(), MintError> {
        let label = format!("fnox-proxy-{name}");
        let minted_at = Utc::now();
        let lease = tokio::time::timeout(
            self.timeout,
            self.backend.create_lease(self.duration, &label),
        )
        .await
        .map_err(|_| {
            MintError::Unusable(format!("it took longer than {}s", self.timeout.as_secs()))
        })?
        .map_err(MintError::Backend)?;
        let recorded_at = Utc::now();
        let recorded = match writer {
            Some(writer) => {
                self.record(name, &label, &lease, recorded_at, setup, writer)
                    .await
            }
            None => Arc::new(AtomicBool::new(true)),
        };
        state.minted.push(Minted {
            lease: lease.clone(),
            recorded_at,
            recorded,
        });

        if lease.expires_at.is_some_and(|at| at <= Utc::now()) {
            return Err(MintError::Unusable(
                "the lease had already expired when it was minted".to_string(),
            ));
        }
        // Every credential is checked before any is used, so requests never
        // mix credentials of two leases
        let mut found = Vec::new();
        for credential in &self.credentials {
            let source = source(name, credential);
            let value = lease.credentials.get(credential).ok_or_else(|| {
                MintError::Unusable(format!(
                    "the lease has no '{credential}'; it produced {}",
                    lease
                        .credentials
                        .keys()
                        .map(String::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            })?;
            values
                .validate(&source, value)
                .map_err(MintError::unusable)?;
            found.push((source, value.clone()));
        }
        for (source, value) in found {
            values
                .replace(&source, value)
                .map_err(MintError::unusable)?;
        }
        state.expires_at = lease.expires_at;
        state.renew_at = Some(renew_at(minted_at, lease.expires_at));
        tracing::info!(
            target: "fnox::proxy",
            lease = name,
            lease_id = lease.lease_id.as_str(),
            expires_at = ?lease.expires_at,
            "minted lease"
        );
        Ok(())
    }

    /// Record a minted lease in the ledger, without waiting for the ledger;
    /// returns the flag set once it is saved. Its credentials are kept, if an
    /// encryption provider can encrypt them, only to revoke it later: the
    /// record never offers them to a command.
    async fn record(
        &self,
        name: &str,
        label: &str,
        lease: &Lease,
        recorded_at: DateTime<Utc>,
        setup: &LeaseSetup,
        writer: &LedgerWriter,
    ) -> Arc<AtomicBool> {
        // Bounded: a provider that waits for a PIN or a key touch must not
        // hold up requests, or revocation at shutdown, which waits for this
        // lease's lock
        let (revoke_credentials, encryption_provider) = match &setup.encryption {
            Some((provider_name, provider)) => {
                let encrypt = lease::encrypt_credentials(provider.as_ref(), &lease.credentials);
                let encrypted = match tokio::time::timeout(LEDGER_TIMEOUT, encrypt).await {
                    Ok(Ok(encrypted)) => Ok(encrypted),
                    Ok(Err(error)) => Err(setup.scrub(&error.to_string())),
                    Err(_) => Err(format!(
                        "encrypting its credentials took longer than {}s",
                        LEDGER_TIMEOUT.as_secs()
                    )),
                };
                match encrypted {
                    Ok(encrypted) => (Some(encrypted), Some(provider_name.clone())),
                    Err(reason) => {
                        tracing::warn!(
                            "fnox proxy: lease '{}' of '{name}' can't be revoked after this session if fnox can't revoke it now: {reason}",
                            lease.lease_id
                        );
                        (None, None)
                    }
                }
            }
            None => (None, None),
        };
        writer.record(LeaseRecord {
            lease_id: lease.lease_id.clone(),
            backend_name: name.to_string(),
            label: label.to_string(),
            created_at: recorded_at,
            expires_at: lease.expires_at,
            revoked: false,
            cached_credentials: None,
            encryption_provider,
            revoke_credentials,
            config_hash: Some(self.config_hash.clone()),
            metadata: lease.metadata.clone(),
        })
    }
}

/// When to replace a lease minted at `minted_at`: [`RENEW_BEFORE`] before it
/// expires, or after three quarters of its lifetime if that is sooner
fn renew_at(minted_at: DateTime<Utc>, expires_at: Option<DateTime<Utc>>) -> RenewAt {
    let Some(expires_at) = expires_at else {
        return RenewAt::Never;
    };
    let lifetime = (expires_at - minted_at).to_std().unwrap_or_default();
    let before = RENEW_BEFORE.min(lifetime / 4);
    RenewAt::At(expires_at - chrono::Duration::from_std(before).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marking_revoked_finds_the_record_by_its_creation_time() {
        let record = |created_at| LeaseRecord {
            lease_id: "lease-1".to_string(),
            backend_name: "forge".to_string(),
            label: "fnox-proxy-forge".to_string(),
            created_at,
            expires_at: None,
            revoked: false,
            cached_credentials: None,
            encryption_provider: None,
            revoke_credentials: Some([("TOKEN".to_string(), "x".to_string())].into()),
            config_hash: None,
            metadata: Default::default(),
        };
        let first = Utc::now() - chrono::Duration::minutes(5);
        let second = Utc::now();
        // The same backend and lease ID, as a `command` lease may print
        let mut ledger = LeaseLedger {
            leases: vec![record(first), record(second)],
        };
        mark_revoked(
            &mut ledger,
            &[("forge".to_string(), "lease-1".to_string(), second)],
        );
        assert!(!ledger.leases[0].revoked);
        assert!(ledger.leases[0].revoke_credentials.is_some());
        assert!(ledger.leases[1].revoked);
        assert!(ledger.leases[1].revoke_credentials.is_none());
    }

    #[test]
    fn a_command_lease_keeps_its_own_longer_timeout() {
        let timeout = |toml: &str| {
            let leases: IndexMap<String, LeaseBackendConfig> =
                toml_edit::de::from_str(toml).unwrap();
            let credentials = [("forge".to_string(), vec!["TOKEN".to_string()])].into();
            let leases = ProxyLeases::new(&leases, &credentials, LeaseSetup::default()).unwrap();
            leases.slots["forge"].timeout
        };
        let command = "[forge]\ntype = \"command\"\ncreate_command = \"true\"\n";
        // Its default of 30s, plus room for it to fire first
        assert_eq!(timeout(command), Duration::from_secs(35));
        let gitlab = "[forge]\ntype = \"gitlab\"\nproject = \"team/app\"\n";
        assert_eq!(timeout(gitlab), LEASE_TIMEOUT);
        assert_eq!(
            timeout(&format!("{command}timeout = \"2m\"\n")),
            Duration::from_secs(125)
        );
    }

    #[test]
    fn renews_before_expiry() {
        let minted = Utc::now();
        let at = |lifetime: i64| match renew_at(
            minted,
            Some(minted + chrono::Duration::seconds(lifetime)),
        ) {
            RenewAt::At(at) => (at - minted).num_seconds(),
            RenewAt::Never => -1,
        };
        // Five minutes early for a long lease, a quarter early for a short one
        assert_eq!(at(3600), 3300);
        assert_eq!(at(400), 300);
        assert!(matches!(renew_at(minted, None), RenewAt::Never));
    }
}
