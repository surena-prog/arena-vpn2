use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::Context;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use geph5_broker_protocol::{AccountLevel, ExitRouteDescriptor};
use mizaru2::{ClientToken, SingleUnblindedSignature, UnblindedSignature};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use stdcode::StdcodeSerializeExt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingMelPow {
    pub puzzle: String,
    pub difficulty: u16,
    pub solution: String,
    pub solved_unix: u64,
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct PersistedStateData {
    #[serde(default)]
    free_secret: Option<String>,
    /// LN-11: Atomic backup of the previous account secret before `rotate_account_secret`
    /// replaces a legacy `9`-prefixed secret with a server-issued `8`-prefixed secret.
    #[serde(default)]
    previous_rotated_secret: Option<String>,
    /// Solved MelPoW puzzle persisted immediately after CPU calculation (`100%`) so that if
    /// `register_user_secret` hits a transient CDN/ISP timeout or process restart, the next
    /// attempt registers the already-solved puzzle in ~1s without repeating 30–35s of MelPoW.
    #[serde(default)]
    pending_melpow: Option<PendingMelPow>,
    /// Keyed by short Blake3 hex of the secret
    #[serde(default)]
    auth_tokens: BTreeMap<String, String>,
    /// Keyed by "<secret_id>:<epoch>", value is base64(stdcode((AccountLevel, ClientToken, UnblindedSignature)))
    #[serde(default)]
    conn_tokens: BTreeMap<String, String>,
    /// Up to 8 base64(stdcode((ClientToken, SingleUnblindedSignature)))
    #[serde(default)]
    bw_tokens: Vec<String>,
    /// Keyed by constraint_cache_key(constraint)
    #[serde(default)]
    cached_routes: BTreeMap<String, ExitRouteDescriptor>,
    /// Keyed by YYYY-MM-DD -> "X.Y.Z.0"
    #[serde(default)]
    redacted_ip_by_day: BTreeMap<String, String>,
}

#[derive(Clone)]
pub struct StateStore {
    file_path: PathBuf,
    inner: Arc<Mutex<PersistedStateData>>,
}

impl StateStore {
    pub fn open(state_dir: &Path) -> anyhow::Result<Self> {
        fs::create_dir_all(state_dir)
            .with_context(|| format!("failed to create state dir {}", state_dir.display()))?;
        let file_path = state_dir.join("state.json");
        let data = if file_path.exists() {
            match fs::read_to_string(&file_path) {
                Ok(raw) => serde_json::from_str::<PersistedStateData>(&raw).unwrap_or_default(),
                Err(_) => PersistedStateData::default(),
            }
        } else {
            PersistedStateData::default()
        };
        Ok(Self {
            file_path,
            inner: Arc::new(Mutex::new(data)),
        })
    }

    pub fn secret_key_id(secret: &str) -> String {
        let h = blake3::hash(secret.as_bytes());
        hex::encode(&h.as_bytes()[..12])
    }

    pub fn free_secret(&self) -> Option<String> {
        self.inner.lock().free_secret.clone()
    }

    pub fn set_free_secret(&self, secret: String) -> anyhow::Result<()> {
        {
            let mut guard = self.inner.lock();
            guard.free_secret = Some(secret);
            guard.pending_melpow = None;
        }
        self.flush()
    }

    pub fn pending_melpow(&self, now_unix: u64, max_age_secs: u64) -> Option<PendingMelPow> {
        let item = self.inner.lock().pending_melpow.clone()?;
        if now_unix.saturating_sub(item.solved_unix) > max_age_secs {
            return None;
        }
        Some(item)
    }

    pub fn set_pending_melpow(&self, item: PendingMelPow) -> anyhow::Result<()> {
        {
            let mut guard = self.inner.lock();
            guard.pending_melpow = Some(item);
        }
        self.flush()
    }

    pub fn clear_pending_melpow(&self) -> anyhow::Result<()> {
        {
            let mut guard = self.inner.lock();
            guard.pending_melpow = None;
        }
        self.flush()
    }

    #[cfg(test)]
    pub fn previous_rotated_secret(&self) -> Option<String> {
        self.inner.lock().previous_rotated_secret.clone()
    }

    /// Atomically backs up `old_secret`, clears stale auth tokens for `old_secret`, and updates
    /// `free_secret` when `update_free_secret` is true (`LN-11`).
    pub fn record_rotated_secret(
        &self,
        old_secret: &str,
        new_secret: &str,
        update_free_secret: bool,
    ) -> anyhow::Result<()> {
        let old_id = Self::secret_key_id(old_secret);
        {
            let mut guard = self.inner.lock();
            guard.previous_rotated_secret = Some(old_secret.to_string());
            guard.auth_tokens.remove(&old_id);
            if update_free_secret {
                guard.free_secret = Some(new_secret.to_string());
            }
        }
        self.flush()
    }

    pub fn auth_token(&self, secret: &str) -> Option<String> {
        let id = Self::secret_key_id(secret);
        self.inner.lock().auth_tokens.get(&id).cloned()
    }

    pub fn set_auth_token(&self, secret: &str, token: String) -> anyhow::Result<()> {
        let id = Self::secret_key_id(secret);
        {
            let mut guard = self.inner.lock();
            guard.auth_tokens.insert(id, token);
        }
        self.flush()
    }

    pub fn clear_auth_token(&self, secret: &str) -> anyhow::Result<()> {
        let id = Self::secret_key_id(secret);
        {
            let mut guard = self.inner.lock();
            guard.auth_tokens.remove(&id);
        }
        self.flush()
    }

    pub fn conn_token(
        &self,
        secret: &str,
        epoch: u16,
    ) -> Option<(AccountLevel, ClientToken, UnblindedSignature)> {
        let key = format!("{}:{epoch}", Self::secret_key_id(secret));
        let encoded = self.inner.lock().conn_tokens.get(&key).cloned()?;
        let bytes = STANDARD_NO_PAD.decode(encoded).ok()?;
        stdcode::deserialize(&bytes).ok()
    }

    pub fn set_conn_token(
        &self,
        secret: &str,
        epoch: u16,
        val: &(AccountLevel, ClientToken, UnblindedSignature),
    ) -> anyhow::Result<()> {
        let key = format!("{}:{epoch}", Self::secret_key_id(secret));
        let encoded = STANDARD_NO_PAD.encode(val.stdcode());
        let min_keep_epoch = mizaru2::current_epoch().saturating_sub(1);
        {
            let mut guard = self.inner.lock();
            guard.conn_tokens.retain(|k, _| {
                k.rsplit_once(':')
                    .and_then(|(_, ep)| ep.parse::<u16>().ok())
                    .map(|ep| ep >= min_keep_epoch)
                    .unwrap_or(false)
            });
            guard.conn_tokens.insert(key, encoded);
        }
        self.flush()
    }

    pub fn bw_token_count(&self) -> usize {
        self.inner.lock().bw_tokens.len()
    }

    pub fn pop_bw_token(&self) -> Option<(ClientToken, SingleUnblindedSignature)> {
        let popped = {
            let mut guard = self.inner.lock();
            guard.bw_tokens.pop()
        }?;
        let _ = self.flush();
        let bytes = STANDARD_NO_PAD.decode(popped).ok()?;
        stdcode::deserialize(&bytes).ok()
    }

    pub fn push_bw_token(
        &self,
        token: ClientToken,
        sig: SingleUnblindedSignature,
    ) -> anyhow::Result<()> {
        let encoded = STANDARD_NO_PAD.encode((token, sig).stdcode());
        {
            let mut guard = self.inner.lock();
            if guard.bw_tokens.len() < 12 {
                guard.bw_tokens.push(encoded);
            }
        }
        self.flush()
    }

    pub fn cached_route(&self, constraint_key: &str) -> Option<ExitRouteDescriptor> {
        self.inner.lock().cached_routes.get(constraint_key).cloned()
    }

    pub fn remove_cached_route(&self, constraint_key: &str) -> anyhow::Result<()> {
        let removed = {
            let mut guard = self.inner.lock();
            guard.cached_routes.remove(constraint_key).is_some()
        };
        if removed {
            self.flush()?;
        }
        Ok(())
    }

    pub fn set_cached_route(
        &self,
        constraint_key: String,
        route: ExitRouteDescriptor,
    ) -> anyhow::Result<()> {
        {
            let mut guard = self.inner.lock();
            guard.cached_routes.insert(constraint_key, route);
            // Bound cached route map size
            while guard.cached_routes.len() > 16 {
                if let Some(first_key) = guard.cached_routes.keys().next().cloned() {
                    guard.cached_routes.remove(&first_key);
                } else {
                    break;
                }
            }
        }
        self.flush()
    }

    pub fn redacted_ip_for_day(&self, day: &str) -> Option<String> {
        self.inner.lock().redacted_ip_by_day.get(day).cloned()
    }

    pub fn set_redacted_ip_for_day(&self, day: String, ip: String) -> anyhow::Result<()> {
        {
            let mut guard = self.inner.lock();
            guard.redacted_ip_by_day.insert(day, ip);
            while guard.redacted_ip_by_day.len() > 2 {
                if let Some(oldest) = guard.redacted_ip_by_day.keys().next().cloned() {
                    guard.redacted_ip_by_day.remove(&oldest);
                } else {
                    break;
                }
            }
        }
        self.flush()
    }

    fn flush(&self) -> anyhow::Result<()> {
        let serialized = {
            let guard = self.inner.lock();
            serde_json::to_vec_pretty(&*guard)?
        };
        let tmp_path = self.file_path.with_extension("json.tmp");
        fs::write(&tmp_path, &serialized)
            .with_context(|| format!("failed writing {}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, &self.file_path).with_context(|| {
            format!(
                "failed atomic rename {} -> {}",
                tmp_path.display(),
                self.file_path.display()
            )
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn persists_and_reloads_state_atomically() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arena-geph5-state-test-{uniq}"));
        let store = StateStore::open(&dir).unwrap();
        store.set_free_secret("test_secret_1234567890".into()).unwrap();
        store
            .set_auth_token("test_secret_1234567890", "tok_abc".into())
            .unwrap();
        store
            .set_redacted_ip_for_day("2026-11-03".into(), "5.200.0.0".into())
            .unwrap();

        let reloaded = StateStore::open(&dir).unwrap();
        assert_eq!(
            reloaded.free_secret().as_deref(),
            Some("test_secret_1234567890")
        );
        assert_eq!(
            reloaded.auth_token("test_secret_1234567890").as_deref(),
            Some("tok_abc")
        );
        assert_eq!(
            reloaded.redacted_ip_for_day("2026-11-03").as_deref(),
            Some("5.200.0.0")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persists_and_clears_pending_melpow_puzzle() {
        let uniq = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("arena-geph5-melpow-test-{uniq}"));
        let store = StateStore::open(&dir).unwrap();
        let item = PendingMelPow {
            puzzle: "deadbeef01234567".into(),
            difficulty: 18,
            solution: "cafebabe89abcdef".into(),
            solved_unix: 1_700_000_000,
        };
        store.set_pending_melpow(item.clone()).unwrap();

        let reloaded = StateStore::open(&dir).unwrap();
        assert_eq!(
            reloaded.pending_melpow(1_700_000_120, 600),
            Some(item.clone())
        );
        assert_eq!(reloaded.pending_melpow(1_700_000_900, 600), None);

        // Saving a permanent free_secret must automatically clear pending_melpow
        reloaded
            .set_free_secret("812345678901234567890123".into())
            .unwrap();
        assert_eq!(reloaded.pending_melpow(1_700_000_120, 600), None);
        let _ = fs::remove_dir_all(&dir);
    }
}
