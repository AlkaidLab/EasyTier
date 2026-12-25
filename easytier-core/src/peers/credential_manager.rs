use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::proto::peer_rpc::{TrustedCredentialPubkey, TrustedCredentialPubkeyProof};

fn default_true() -> bool {
    true
}

fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[derive(Debug, Clone)]
pub struct CredentialCreateOptions {
    pub groups: Vec<String>,
    pub allow_relay: bool,
    pub allowed_proxy_cidrs: Vec<String>,
    pub ttl: Duration,
    pub credential_id: Option<String>,
    pub reusable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CredentialEntry {
    pubkey: String,
    #[serde(default)]
    secret: String,
    groups: Vec<String>,
    allow_relay: bool,
    allowed_proxy_cidrs: Vec<String>,
    #[serde(default = "default_true")]
    reusable: bool,
    expiry_unix: i64,
    created_at_unix: i64,
}

impl CredentialEntry {
    fn is_active_at(&self, now: i64) -> bool {
        self.expiry_unix > now
    }

    fn to_trusted_credential(&self) -> Option<TrustedCredentialPubkey> {
        Some(TrustedCredentialPubkey {
            pubkey: CredentialManager::decode_pubkey_b64(&self.pubkey)?,
            groups: self.groups.clone(),
            allow_relay: self.allow_relay,
            expiry_unix: self.expiry_unix,
            allowed_proxy_cidrs: self.allowed_proxy_cidrs.clone(),
            reusable: Some(self.reusable),
        })
    }

    fn to_credential_info(&self, credential_id: &str) -> CredentialInfo {
        CredentialInfo {
            credential_id: credential_id.to_string(),
            groups: self.groups.clone(),
            allow_relay: self.allow_relay,
            expiry_unix: self.expiry_unix,
            allowed_proxy_cidrs: self.allowed_proxy_cidrs.clone(),
            reusable: Some(self.reusable),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialInfo {
    pub credential_id: String,
    pub groups: Vec<String>,
    pub allow_relay: bool,
    pub expiry_unix: i64,
    pub allowed_proxy_cidrs: Vec<String>,
    pub reusable: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedCredential {
    pub credential_id: String,
    pub secret: String,
    pub changed: bool,
}

pub trait CredentialStorage: Send + Sync + 'static {
    fn load(&self) -> anyhow::Result<Option<String>>;
    fn store(&self, serialized_credentials: &str) -> anyhow::Result<()>;

    /// Stores the contents only when the last loaded contents are still
    /// present. Storages without a conditional-write primitive retain the
    /// legacy behavior.
    fn store_if_unchanged(
        &self,
        _expected_contents: Option<&str>,
        serialized_credentials: &str,
    ) -> anyhow::Result<()> {
        self.store(serialized_credentials)
    }

    /// A storage with change notifications is published by its host. The
    /// manager only reads it, so the host stays the single writer.
    fn has_change_notification(&self) -> bool {
        false
    }

    fn wait_for_change(&self) -> anyhow::Result<bool> {
        Ok(false)
    }

    /// Marks the initial load or a reload as applied, including unchanged or
    /// deleted contents. The publisher resets this acknowledgement right
    /// before publishing new contents and waits for it before publishing
    /// again, so an acknowledgement always answers the newest request.
    fn acknowledge_reload(&self) -> anyhow::Result<()> {
        Ok(())
    }

    /// Withdraws a previous acknowledgement because the published contents
    /// could not be read or parsed. The publisher then stops treating the
    /// runtime state as its latest publication.
    fn retract_reload(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

pub(crate) struct CredentialManager {
    credentials: Mutex<HashMap<String, CredentialEntry>>,
    storage: Option<Arc<dyn CredentialStorage>>,
    storage_write: Mutex<()>,
    /// Exact file contents observed by the latest successful reload.
    storage_snapshot: Mutex<Option<String>>,
    /// Set when a reread replaced the allowlist, until a caller reports it.
    stored_changed: AtomicBool,
}

impl Default for CredentialManager {
    fn default() -> Self {
        Self::new()
    }
}

impl CredentialManager {
    pub fn new() -> Self {
        Self {
            credentials: Mutex::new(HashMap::new()),
            storage: None,
            storage_write: Mutex::new(()),
            storage_snapshot: Mutex::new(None),
            stored_changed: AtomicBool::new(false),
        }
    }

    pub fn from_storage(storage: Arc<dyn CredentialStorage>) -> Self {
        let manager = Self {
            credentials: Mutex::new(HashMap::new()),
            storage: Some(storage),
            storage_write: Mutex::new(()),
            storage_snapshot: Mutex::new(None),
            stored_changed: AtomicBool::new(false),
        };
        if let Err(error) = manager.reload_from_storage() {
            tracing::warn!(?error, "failed to load stored credentials");
        }
        manager
    }

    pub fn reload_from_storage(&self) -> anyhow::Result<bool> {
        let Some(storage) = &self.storage else {
            return Ok(false);
        };
        let _storage_write = self.storage_write.lock().unwrap();
        if let Err(error) = self.refresh_from_storage() {
            // The publisher waits for the acknowledgement. Clear it so its
            // wait fails and it recovers on its own instead of assuming the
            // published contents are in force.
            Self::withdraw_acknowledgement(storage.as_ref());
            return Err(error);
        }
        // The applied contents are reported even when the confirmation below
        // fails, so subscribers never miss a change that is already in force.
        let changed = self.take_stored_change();
        let confirmed = !storage.has_change_notification() || {
            // The publisher may have replaced the contents since they were
            // read. Confirming then would vouch for a publication that is not
            // in force, so leave that to the pending request instead.
            match read_stored_entries(storage.as_ref()) {
                Ok(latest) => self.with_entries(|entries| *entries == latest),
                Err(error) => {
                    tracing::warn!(?error, "failed to confirm the stored credentials");
                    Self::withdraw_acknowledgement(storage.as_ref());
                    false
                }
            }
        };
        if confirmed {
            if let Err(error) = storage.acknowledge_reload() {
                // The new keys are already in force. Still notify routing and
                // close revoked connections if the acknowledgement failed.
                tracing::warn!(?error, "failed to acknowledge credential reload");
            }
        }
        Ok(changed)
    }

    /// Withdraws the acknowledgement so the publisher's wait fails instead of
    /// trusting runtime state that does not match its latest publication.
    fn withdraw_acknowledgement(storage: &dyn CredentialStorage) {
        if let Err(retract_error) = storage.retract_reload() {
            tracing::warn!(
                ?retract_error,
                "failed to withdraw the credential reload acknowledgement"
            );
        }
    }

    /// Replaces the runtime allowlist with the stored contents. Callers must
    /// hold the storage write lock.
    fn refresh_from_storage(&self) -> anyhow::Result<bool> {
        let Some(storage) = &self.storage else {
            return Ok(false);
        };
        let serialized = storage.load()?;
        let loaded = parse_stored_entries(serialized.as_deref())?;
        *self.storage_snapshot.lock().unwrap() = serialized;
        let mut credentials = self.credentials.lock().unwrap();
        if *credentials == loaded {
            return Ok(false);
        }
        *credentials = loaded;
        self.stored_changed.store(true, Ordering::Release);
        Ok(true)
    }

    /// Reports a change picked up from storage that no caller has returned yet.
    pub fn take_stored_change(&self) -> bool {
        self.stored_changed.swap(false, Ordering::Acquire)
    }

    pub fn with_entries<R>(&self, f: impl FnOnce(&HashMap<String, CredentialEntry>) -> R) -> R {
        let credentials = self.credentials.lock().unwrap();
        f(&credentials)
    }

    /// Generates a credential and persists it on top of the publisher's latest
    /// contents, so a deletion published by the host is never written back.
    /// Nothing changes when the write fails.
    pub fn generate_credential_with_options(
        &self,
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        ttl: Duration,
        credential_id: Option<String>,
        reusable: bool,
    ) -> anyhow::Result<GeneratedCredential> {
        let _storage_write = self.storage_write.lock().unwrap();
        self.refresh_from_storage()?;
        let mut entries = self.with_entries(|entries| entries.clone());
        let now = current_unix_timestamp();
        let before_len = entries.len();
        entries.retain(|_, entry| entry.is_active_at(now));
        let dropped_expired = before_len != entries.len();
        let generated = {
            let requested = credential_id
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty());
            let reused = requested.as_ref().and_then(|id| {
                entries
                    .get(id)
                    .filter(|entry| !entry.secret.is_empty())
                    .map(|entry| (id.clone(), entry.secret.clone()))
            });
            match reused {
                Some((id, secret)) => GeneratedCredential {
                    credential_id: id,
                    secret,
                    changed: false,
                },
                None => {
                    let id = requested.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
                    let (entry, secret) =
                        Self::build_entry(groups, allow_relay, allowed_proxy_cidrs, reusable, ttl);
                    entries.insert(id.clone(), entry);
                    GeneratedCredential {
                        credential_id: id,
                        secret,
                        changed: true,
                    }
                }
            }
        };
        if generated.changed || dropped_expired {
            if let Err(error) = self.persist_entries(&entries) {
                // A reused credential is already stored, but revalidate it if
                // the expired-entry cleanup raced with another writer.
                if generated.changed {
                    return Err(error.context("failed to store the generated credential"));
                }
                if let Err(reload_error) = self.refresh_from_storage() {
                    return Err(error.context(format!(
                        "failed to recheck the reused credential after a storage error: {reload_error}"
                    )));
                }
                let still_current = self.with_entries(|entries| {
                    entries.get(&generated.credential_id).is_some_and(|entry| {
                        entry.secret == generated.secret
                            && entry.is_active_at(current_unix_timestamp())
                    })
                });
                if !still_current {
                    return Err(error.context(
                        "reused credential changed while expired credentials were being stored",
                    ));
                }
                tracing::warn!(?error, "failed to store credentials");
            } else {
                *self.credentials.lock().unwrap() = entries;
                if dropped_expired {
                    self.stored_changed.store(true, Ordering::Release);
                }
            }
        }
        Ok(generated)
    }

    fn build_entry(
        groups: Vec<String>,
        allow_relay: bool,
        allowed_proxy_cidrs: Vec<String>,
        reusable: bool,
        ttl: Duration,
    ) -> (CredentialEntry, String) {
        let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = PublicKey::from(&private);
        let pubkey = BASE64_STANDARD.encode(public.as_bytes());
        let secret = BASE64_STANDARD.encode(private.as_bytes());

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let expiry_unix = now + ttl.as_secs() as i64;

        let entry = CredentialEntry {
            pubkey,
            secret: secret.clone(),
            groups,
            allow_relay,
            allowed_proxy_cidrs,
            reusable,
            expiry_unix,
            created_at_unix: now,
        };
        (entry, secret)
    }

    /// Revokes a credential and persists the result on top of the publisher's
    /// latest contents. Nothing changes when the write fails.
    pub fn revoke_credential(&self, credential_id: &str) -> anyhow::Result<bool> {
        let _storage_write = self.storage_write.lock().unwrap();
        self.refresh_from_storage()?;
        let mut entries = self.with_entries(|entries| entries.clone());
        if entries.remove(credential_id).is_none() {
            return Ok(false);
        }
        if let Err(error) = self.persist_entries(&entries) {
            return Err(error.context("failed to store the revoked credential"));
        }
        *self.credentials.lock().unwrap() = entries;
        Ok(true)
    }

    /// Drops expired credentials and persists the result on top of the
    /// publisher's latest contents, so a deletion published by the host is
    /// never written back. Expired entries are inactive either way, so a
    /// failed write is only logged.
    pub fn remove_expired_credentials(&self) -> bool {
        let now = current_unix_timestamp();
        if self.with_entries(|entries| entries.values().all(|entry| entry.is_active_at(now))) {
            return self.take_stored_change();
        }
        let _storage_write = self.storage_write.lock().unwrap();
        if let Err(error) = self.refresh_from_storage() {
            // Never write over contents that could not be read.
            tracing::warn!(
                ?error,
                "failed to reread stored credentials before removing expired entries"
            );
            let dropped = self.drop_expired_credentials(now);
            return self.take_stored_change() || dropped;
        };
        let dropped = self.drop_expired_credentials(now);
        if dropped {
            // A published allowlist only loses the entry in memory. The host
            // drops it from the file with its next publication.
            if !self.has_change_notification() {
                if let Err(error) = self.persist() {
                    tracing::warn!(?error, "failed to store credentials");
                }
            }
        }
        self.take_stored_change() || dropped
    }

    /// Drops expired credentials from memory. Callers must hold the storage
    /// write lock.
    fn drop_expired_credentials(&self, now: i64) -> bool {
        let mut credentials = self.credentials.lock().unwrap();
        let before = credentials.len();
        credentials.retain(|_, entry| entry.is_active_at(now));
        before != credentials.len()
    }

    pub fn get_trusted_pubkeys(&self, network_secret: &str) -> Vec<TrustedCredentialPubkeyProof> {
        let now = current_unix_timestamp();

        self.credentials
            .lock()
            .unwrap()
            .values()
            .filter(|entry| entry.is_active_at(now))
            .filter_map(|entry| {
                entry.to_trusted_credential().map(|credential| {
                    TrustedCredentialPubkeyProof::new_signed(credential, network_secret)
                })
            })
            .collect()
    }

    pub fn is_pubkey_trusted(&self, pubkey: &[u8]) -> bool {
        let now = current_unix_timestamp();

        let encoded = BASE64_STANDARD.encode(pubkey);
        self.credentials
            .lock()
            .unwrap()
            .values()
            .any(|entry| entry.pubkey == encoded && entry.is_active_at(now))
    }

    pub fn trusted_public_keys(&self) -> Vec<[u8; 32]> {
        let now = current_unix_timestamp();
        self.credentials
            .lock()
            .unwrap()
            .values()
            .filter(|entry| entry.is_active_at(now))
            .filter_map(|entry| {
                let decoded = BASE64_STANDARD.decode(&entry.pubkey).ok()?;
                decoded.try_into().ok()
            })
            .collect()
    }

    pub fn uses_storage(&self) -> bool {
        self.storage.is_some()
    }

    pub fn has_change_notification(&self) -> bool {
        self.storage
            .as_ref()
            .is_some_and(|storage| storage.has_change_notification())
    }

    pub fn wait_for_change(&self) -> anyhow::Result<bool> {
        self.storage
            .as_ref()
            .map_or(Ok(false), |storage| storage.wait_for_change())
    }

    pub fn list_credentials(&self) -> Vec<CredentialInfo> {
        let now = current_unix_timestamp();

        self.credentials
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, entry)| entry.is_active_at(now))
            .map(|(id, entry)| entry.to_credential_info(id))
            .collect()
    }

    fn decode_pubkey_b64(s: &str) -> Option<Vec<u8>> {
        let decoded = BASE64_STANDARD.decode(s).ok()?;
        if decoded.len() != 32 {
            return None;
        }
        Some(decoded)
    }

    /// Persists the current in-memory credentials. Callers must already hold
    /// the storage write lock so each mutation is written out atomically with
    /// its change.
    fn persist(&self) -> anyhow::Result<()> {
        let entries = self.with_entries(|entries| entries.clone());
        self.persist_entries(&entries)
    }

    fn persist_entries(&self, entries: &HashMap<String, CredentialEntry>) -> anyhow::Result<()> {
        let Some(storage) = &self.storage else {
            return Ok(());
        };
        anyhow::ensure!(
            !storage.has_change_notification(),
            "the credential file is published by the host while a reload event is configured"
        );
        let serialized = serde_json::to_string_pretty(entries)?;
        let expected = self.storage_snapshot.lock().unwrap().clone();
        storage.store_if_unchanged(expected.as_deref(), &serialized)?;
        *self.storage_snapshot.lock().unwrap() = Some(serialized);
        Ok(())
    }
}

fn read_stored_entries(
    storage: &dyn CredentialStorage,
) -> anyhow::Result<HashMap<String, CredentialEntry>> {
    parse_stored_entries(storage.load()?.as_deref())
}

fn parse_stored_entries(
    serialized: Option<&str>,
) -> anyhow::Result<HashMap<String, CredentialEntry>> {
    match serialized {
        Some(serialized) => Ok(serde_json::from_str(serialized)?),
        None => Ok(HashMap::new()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;

    impl CredentialManager {
        pub(crate) fn generate_credential(
            &self,
            groups: Vec<String>,
            allow_relay: bool,
            allowed_proxy_cidrs: Vec<String>,
            ttl: Duration,
        ) -> anyhow::Result<GeneratedCredential> {
            self.generate_credential_with_options(
                groups,
                allow_relay,
                allowed_proxy_cidrs,
                ttl,
                None,
                true,
            )
        }

        fn generate_credential_with_id(
            &self,
            groups: Vec<String>,
            allow_relay: bool,
            allowed_proxy_cidrs: Vec<String>,
            ttl: Duration,
            credential_id: Option<String>,
        ) -> anyhow::Result<GeneratedCredential> {
            self.generate_credential_with_options(
                groups,
                allow_relay,
                allowed_proxy_cidrs,
                ttl,
                credential_id,
                true,
            )
        }
    }

    #[derive(Default)]
    struct MemoryCredentialStorage {
        serialized: Mutex<Option<String>>,
    }

    impl CredentialStorage for MemoryCredentialStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            Ok(self.serialized.lock().unwrap().clone())
        }

        fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
            *self.serialized.lock().unwrap() = Some(serialized_credentials.to_owned());
            Ok(())
        }
    }

    #[derive(Default)]
    struct FaultInjectionCredentialStorage {
        serialized: Mutex<Option<String>>,
        fail_load: AtomicBool,
        fail_store: AtomicBool,
        published: AtomicBool,
        stores: AtomicUsize,
        acknowledged_reloads: AtomicUsize,
        retracted_reloads: AtomicUsize,
    }

    impl CredentialStorage for FaultInjectionCredentialStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            if self.fail_load.load(Ordering::SeqCst) {
                anyhow::bail!("simulated storage read failure");
            }
            Ok(self.serialized.lock().unwrap().clone())
        }

        fn store(&self, serialized_credentials: &str) -> anyhow::Result<()> {
            self.stores.fetch_add(1, Ordering::SeqCst);
            if self.fail_store.load(Ordering::SeqCst) {
                anyhow::bail!("simulated storage write failure");
            }
            *self.serialized.lock().unwrap() = Some(serialized_credentials.to_owned());
            Ok(())
        }

        fn has_change_notification(&self) -> bool {
            self.published.load(Ordering::SeqCst)
        }

        fn acknowledge_reload(&self) -> anyhow::Result<()> {
            self.acknowledged_reloads.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn retract_reload(&self) -> anyhow::Result<()> {
            self.retracted_reloads.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[derive(Default)]
    struct ReplacedDuringLoadStorage {
        replacement: Mutex<Option<String>>,
        loads: Mutex<usize>,
        acknowledgements: AtomicUsize,
    }

    impl CredentialStorage for ReplacedDuringLoadStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            // The publisher replaces the empty file right after the first read.
            let mut loads = self.loads.lock().unwrap();
            *loads += 1;
            let serialized = if *loads == 1 {
                "{}".to_owned()
            } else {
                self.replacement
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "{}".to_owned())
            };
            Ok(Some(serialized))
        }

        fn store(&self, _: &str) -> anyhow::Result<()> {
            unreachable!("the host publishes this storage")
        }

        fn has_change_notification(&self) -> bool {
            true
        }

        fn acknowledge_reload(&self) -> anyhow::Result<()> {
            self.acknowledgements.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    fn public_key_bytes(secret: &str) -> Vec<u8> {
        let secret_bytes: [u8; 32] = BASE64_STANDARD.decode(secret).unwrap().try_into().unwrap();
        PublicKey::from(&StaticSecret::from(secret_bytes))
            .as_bytes()
            .to_vec()
    }

    #[derive(Default)]
    struct ScriptedStorage {
        reads: Mutex<VecDeque<anyhow::Result<Option<String>>>>,
        acknowledgements: AtomicUsize,
        retractions: AtomicUsize,
    }

    impl CredentialStorage for ScriptedStorage {
        fn load(&self) -> anyhow::Result<Option<String>> {
            self.reads
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected read")
        }

        fn store(&self, _: &str) -> anyhow::Result<()> {
            unreachable!("the host publishes this storage")
        }

        fn has_change_notification(&self) -> bool {
            true
        }

        fn acknowledge_reload(&self) -> anyhow::Result<()> {
            self.acknowledgements.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn retract_reload(&self) -> anyhow::Result<()> {
            self.retractions.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn generate_and_revoke_credential() {
        let mgr = CredentialManager::new();
        let generated = mgr
            .generate_credential(
                vec!["guest".to_string()],
                false,
                vec![],
                Duration::from_secs(3600),
            )
            .unwrap();

        assert!(!generated.credential_id.is_empty());
        assert!(!generated.secret.is_empty());
        assert!(generated.changed);
        assert!(uuid::Uuid::parse_str(&generated.credential_id).is_ok());

        let privkey_bytes: [u8; 32] = BASE64_STANDARD
            .decode(&generated.secret)
            .unwrap()
            .try_into()
            .unwrap();
        let private = StaticSecret::from(privkey_bytes);
        let pubkey_bytes = PublicKey::from(&private).as_bytes().to_vec();
        assert!(mgr.is_pubkey_trusted(&pubkey_bytes));

        let trusted = mgr.get_trusted_pubkeys("sec");
        assert_eq!(trusted.len(), 1);
        assert_eq!(
            trusted[0].credential.as_ref().unwrap().groups,
            vec!["guest".to_string()]
        );
        assert_eq!(trusted[0].credential.as_ref().unwrap().reusable, Some(true));

        assert!(mgr.revoke_credential(&generated.credential_id).unwrap());
        assert!(!mgr.is_pubkey_trusted(&pubkey_bytes));
        assert!(mgr.get_trusted_pubkeys("sec").is_empty());
    }

    #[test]
    fn fixed_id_reuses_existing_secret() {
        let mgr = CredentialManager::new();
        let fixed_id = "fixed-credential-id".to_string();
        let first = mgr
            .generate_credential_with_id(
                vec!["group-a".to_string()],
                false,
                vec!["10.0.0.0/24".to_string()],
                Duration::from_secs(3600),
                Some(fixed_id.clone()),
            )
            .unwrap();
        let second = mgr
            .generate_credential_with_id(
                vec!["group-b".to_string()],
                true,
                vec!["192.168.0.0/16".to_string()],
                Duration::from_secs(7200),
                Some(fixed_id.clone()),
            )
            .unwrap();

        assert_eq!(first.credential_id, fixed_id);
        assert_eq!(second.credential_id, fixed_id);
        assert_eq!(first.secret, second.secret);
        assert!(first.changed);
        assert!(!second.changed);

        let list = mgr.list_credentials();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].credential_id, fixed_id);
        assert_eq!(list[0].groups, vec!["group-a".to_string()]);
        assert!(!list[0].allow_relay);
        assert_eq!(list[0].allowed_proxy_cidrs, vec!["10.0.0.0/24".to_string()]);
        assert_eq!(list[0].reusable, Some(true));
    }

    #[test]
    fn reload_from_storage_replaces_the_runtime_allowlist() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let writer = CredentialManager::from_storage(storage);
        let generated = writer
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();
        let secret_bytes: [u8; 32] = BASE64_STANDARD
            .decode(generated.secret)
            .unwrap()
            .try_into()
            .unwrap();
        let public_key = PublicKey::from(&StaticSecret::from(secret_bytes));

        assert!(manager.reload_from_storage().unwrap());
        assert!(manager.is_pubkey_trusted(public_key.as_bytes()));
        assert!(!manager.reload_from_storage().unwrap());

        assert!(writer.revoke_credential(&generated.credential_id).unwrap());
        assert!(manager.reload_from_storage().unwrap());
        assert!(!manager.is_pubkey_trusted(public_key.as_bytes()));
    }

    #[test]
    fn storage_deletion_clears_the_runtime_allowlist() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let writer = CredentialManager::from_storage(storage.clone());
        let generated = writer
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();
        let secret_bytes: [u8; 32] = BASE64_STANDARD
            .decode(&generated.secret)
            .unwrap()
            .try_into()
            .unwrap();
        let public_key = PublicKey::from(&StaticSecret::from(secret_bytes));

        assert!(manager.reload_from_storage().unwrap());
        assert!(manager.is_pubkey_trusted(public_key.as_bytes()));

        *storage.serialized.lock().unwrap() = None;
        assert!(manager.reload_from_storage().unwrap());
        assert!(!manager.is_pubkey_trusted(public_key.as_bytes()));
        assert!(manager.list_credentials().is_empty());
    }

    #[test]
    fn reload_acknowledges_applications_and_retracts_after_failures() {
        let storage = Arc::new(FaultInjectionCredentialStorage::default());
        storage.fail_load.store(true, Ordering::SeqCst);
        let manager = CredentialManager::from_storage(storage.clone());
        let acknowledgements = || storage.acknowledged_reloads.load(Ordering::SeqCst);
        let retractions = || storage.retracted_reloads.load(Ordering::SeqCst);
        assert_eq!(acknowledgements(), 0);
        // A publisher that finds the acknowledgement set knows its latest
        // publication is applied. A failed initial load must withdraw it.
        assert_eq!(retractions(), 1);

        storage.fail_load.store(false, Ordering::SeqCst);
        let writer = CredentialManager::from_storage(storage.clone());
        assert_eq!(acknowledgements(), 1);

        let generated = writer
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();
        assert!(manager.reload_from_storage().unwrap());
        assert_eq!(acknowledgements(), 2);

        // Unchanged contents are still acknowledged.
        assert!(!manager.reload_from_storage().unwrap());
        assert_eq!(acknowledgements(), 3);

        // Read failures withdraw the acknowledgement instead.
        storage.fail_load.store(true, Ordering::SeqCst);
        assert!(manager.reload_from_storage().is_err());
        assert_eq!(acknowledgements(), 3);
        assert_eq!(retractions(), 2);
        storage.fail_load.store(false, Ordering::SeqCst);

        // So do parse failures. The previous contents stay in force.
        *storage.serialized.lock().unwrap() = Some("not json".to_owned());
        assert!(manager.reload_from_storage().is_err());
        assert_eq!(acknowledgements(), 3);
        assert_eq!(retractions(), 3);
        assert_eq!(
            manager.list_credentials()[0].credential_id,
            generated.credential_id
        );

        // Deleting the file clears the runtime allowlist and is acknowledged.
        *storage.serialized.lock().unwrap() = None;
        assert!(manager.reload_from_storage().unwrap());
        assert_eq!(acknowledgements(), 4);
    }

    #[test]
    fn failed_persist_keeps_the_previous_state_and_reports_the_failure() {
        let storage = Arc::new(FaultInjectionCredentialStorage::default());
        storage.fail_store.store(true, Ordering::SeqCst);
        let manager = CredentialManager::from_storage(storage.clone());

        // A generation that cannot be stored is reported and leaves no trace.
        assert!(
            manager
                .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
                .is_err()
        );
        assert!(manager.list_credentials().is_empty());
        assert!(storage.load().unwrap().is_none());

        // A stored credential can be revoked once writes work again. A failed
        // revocation is reported and keeps the credential in force.
        storage.fail_store.store(false, Ordering::SeqCst);
        let generated = manager
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();
        let pubkey_bytes = public_key_bytes(&generated.secret);
        storage.fail_store.store(true, Ordering::SeqCst);
        assert!(manager.revoke_credential(&generated.credential_id).is_err());
        assert!(manager.is_pubkey_trusted(&pubkey_bytes));

        storage.fail_store.store(false, Ordering::SeqCst);
        assert!(manager.revoke_credential(&generated.credential_id).unwrap());
        assert!(!manager.is_pubkey_trusted(&pubkey_bytes));
        let reloaded = CredentialManager::from_storage(storage);
        assert!(reloaded.list_credentials().is_empty());
    }

    #[test]
    fn local_writes_keep_the_publishers_latest_contents() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let publisher = CredentialManager::from_storage(storage.clone());
        let revoked = publisher
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();
        let revoked_key = public_key_bytes(&revoked.secret);
        assert!(manager.reload_from_storage().unwrap());

        // The publisher drops one device and admits another while the manager
        // has not reloaded, as before the next poll or notification.
        assert!(publisher.revoke_credential(&revoked.credential_id).unwrap());
        let kept = publisher
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();
        let added = manager
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();

        let reloaded = CredentialManager::from_storage(storage.clone());
        assert!(!reloaded.is_pubkey_trusted(&revoked_key));
        assert!(reloaded.is_pubkey_trusted(&public_key_bytes(&kept.secret)));
        assert!(reloaded.is_pubkey_trusted(&public_key_bytes(&added.secret)));
        assert!(!manager.is_pubkey_trusted(&revoked_key));

        assert!(manager.revoke_credential(&kept.credential_id).unwrap());
        let reloaded = CredentialManager::from_storage(storage);
        assert!(!reloaded.is_pubkey_trusted(&public_key_bytes(&kept.secret)));
        assert!(!reloaded.is_pubkey_trusted(&revoked_key));
        assert!(reloaded.is_pubkey_trusted(&public_key_bytes(&added.secret)));
    }

    #[test]
    fn expired_removal_never_restores_a_published_deletion() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let publisher = CredentialManager::from_storage(storage.clone());
        let revoked = publisher
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();
        let revoked_key = public_key_bytes(&revoked.secret);
        // The publisher also stored a credential that is already expired.
        publisher
            .generate_credential(vec![], false, vec![], Duration::ZERO)
            .unwrap();
        assert!(manager.reload_from_storage().unwrap());

        // The publisher drops the active device. Removing the expired entry
        // from the manager must not write that device back.
        assert!(publisher.revoke_credential(&revoked.credential_id).unwrap());
        assert!(manager.remove_expired_credentials());

        let reloaded = CredentialManager::from_storage(storage);
        assert!(!reloaded.is_pubkey_trusted(&revoked_key));
        assert!(reloaded.list_credentials().is_empty());
        assert!(manager.list_credentials().is_empty());
    }

    #[test]
    fn published_storage_is_never_written_back() {
        let storage = Arc::new(FaultInjectionCredentialStorage::default());
        storage.published.store(true, Ordering::SeqCst);
        // The host published one credential that is already expired.
        let (expired, _) =
            CredentialManager::build_entry(vec![], false, vec![], true, Duration::ZERO);
        *storage.serialized.lock().unwrap() =
            Some(serde_json::to_string(&HashMap::from([("expired".to_owned(), expired)])).unwrap());
        let manager = CredentialManager::from_storage(storage.clone());

        // The host is the single writer. Management changes are refused and
        // expiry is dropped from memory only.
        assert!(
            manager
                .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
                .is_err()
        );
        assert!(manager.revoke_credential("expired").is_err());
        assert!(manager.remove_expired_credentials());
        assert!(manager.list_credentials().is_empty());
        assert_eq!(storage.stores.load(Ordering::SeqCst), 0);
        assert!(storage.load().unwrap().is_some());
    }

    #[test]
    fn reload_reports_contents_applied_before_a_failed_confirmation() {
        let (device, _) =
            CredentialManager::build_entry(vec![], false, vec![], true, Duration::from_secs(3600));
        let published =
            serde_json::to_string(&HashMap::from([("device".to_owned(), device)])).unwrap();
        let storage = Arc::new(ScriptedStorage::default());
        // The initial load and its confirmation see an empty file. The next
        // reload reads the publication while its confirmation read fails. The
        // reload after that sees the publication twice.
        *storage.reads.lock().unwrap() = VecDeque::from([
            Ok(Some("{}".to_owned())),
            Ok(Some("{}".to_owned())),
            Ok(Some(published.clone())),
            Err(anyhow::anyhow!("simulated read failure")),
            Ok(Some(published.clone())),
            Ok(Some(published)),
        ]);
        let manager = CredentialManager::from_storage(storage.clone());
        assert!(manager.list_credentials().is_empty());
        assert_eq!(storage.acknowledgements.load(Ordering::SeqCst), 1);

        // The device is in force although the confirmation failed.
        assert!(manager.reload_from_storage().unwrap());
        assert_eq!(manager.list_credentials().len(), 1);
        assert_eq!(storage.acknowledgements.load(Ordering::SeqCst), 1);
        assert_eq!(storage.retractions.load(Ordering::SeqCst), 1);

        assert!(!manager.reload_from_storage().unwrap());
        assert_eq!(storage.acknowledgements.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn reread_changes_are_reported_alongside_local_results() {
        let storage = Arc::new(FaultInjectionCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let publisher = CredentialManager::from_storage(storage.clone());
        let revoked = publisher
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();
        let revoked_key = public_key_bytes(&revoked.secret);
        assert!(manager.reload_from_storage().unwrap());
        assert!(publisher.revoke_credential(&revoked.credential_id).unwrap());

        // Revoking an unknown id still reports the deletion the reread applied.
        assert!(!manager.revoke_credential("unknown").unwrap());
        assert!(!manager.is_pubkey_trusted(&revoked_key));
        assert!(manager.take_stored_change());
        assert!(!manager.take_stored_change());

        // A generation that cannot be stored keeps the publisher's changes.
        publisher
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();
        storage.fail_store.store(true, Ordering::SeqCst);
        assert!(
            manager
                .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
                .is_err()
        );
        assert!(!manager.is_pubkey_trusted(&revoked_key));
        assert_eq!(manager.list_credentials().len(), 1);
        assert!(manager.take_stored_change());
    }

    #[test]
    fn acknowledgement_waits_for_the_contents_actually_loaded() {
        let (device, _) =
            CredentialManager::build_entry(vec![], false, vec![], true, Duration::from_secs(3600));
        let storage = Arc::new(ReplacedDuringLoadStorage::default());
        *storage.replacement.lock().unwrap() =
            Some(serde_json::to_string(&HashMap::from([("device".to_owned(), device)])).unwrap());
        let manager = CredentialManager::from_storage(storage.clone());

        // The initial load read an empty file although the publisher had
        // already replaced it. Confirming the empty allowlist would tell a
        // publisher waiting for the device that its publication is in force.
        assert!(manager.list_credentials().is_empty());
        assert_eq!(storage.acknowledgements.load(Ordering::SeqCst), 0);

        // The pending request loads the replacement, which is then confirmed.
        assert!(manager.reload_from_storage().unwrap());
        assert_eq!(manager.list_credentials().len(), 1);
        assert_eq!(storage.acknowledgements.load(Ordering::SeqCst), 1);

        // Unchanged contents are confirmed again.
        assert!(!manager.reload_from_storage().unwrap());
        assert_eq!(storage.acknowledgements.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn expired_credentials_are_filtered() {
        let mgr = CredentialManager::new();
        mgr.generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();
        mgr.generate_credential(vec![], false, vec![], Duration::ZERO)
            .unwrap();

        assert_eq!(mgr.list_credentials().len(), 1);
        assert!(mgr.remove_expired_credentials());
        assert_eq!(mgr.list_credentials().len(), 1);
    }

    #[test]
    fn injected_storage_loads_and_persists_mutations() {
        let storage = Arc::new(MemoryCredentialStorage::default());
        let manager = CredentialManager::from_storage(storage.clone());
        let generated = manager
            .generate_credential(vec![], false, vec![], Duration::from_secs(3600))
            .unwrap();

        let reloaded = CredentialManager::from_storage(storage.clone());
        assert_eq!(
            reloaded.list_credentials()[0].credential_id,
            generated.credential_id
        );

        assert!(manager.revoke_credential(&generated.credential_id).unwrap());
        let reloaded = CredentialManager::from_storage(storage);
        assert!(reloaded.list_credentials().is_empty());
    }

    #[test]
    fn malformed_storage_starts_with_empty_credentials() {
        let storage = Arc::new(MemoryCredentialStorage {
            serialized: Mutex::new(Some("not json".to_owned())),
        });

        let manager = CredentialManager::from_storage(storage);

        assert!(manager.list_credentials().is_empty());
    }
}
